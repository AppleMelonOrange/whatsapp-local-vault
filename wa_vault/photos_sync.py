# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Apple Photos library indexing, exact-hash matching, triage, and unified Media gallery."""

from __future__ import annotations

import base64
import io
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from wa_vault.enrich import (
    FACE_TOKEN_ENGINE,
    _adapter_file,
    _terminate_adapter_proc,
    connect_enrich,
    ensure_enrich_migrated,
    has_enrich_db,
    init_enrich_db,
)
from wa_vault.face_sync import (
    FACE_SCAN_IMAGE_MIMES,
    FACE_SCAN_VIDEO_MIMES,
    _classify_extract_error,
    _validate_photos_source_config,
    get_priority_person_uuids,
)
from wa_vault.layered import resolve_overlay_dir
from wa_vault.photos_visual import (
    GALLERY_LIKELY_QUALITIES,
    compare_visual_quality,
    fingerprint_from_bmp,
    fingerprint_local_media,
    match_visual_candidates,
    summarize_item_visual_quality,
)
from wa_vault.schema import connect_vault
from wa_vault.settings import _validate_photos_import_album, photos_library_id

PHOTOS_SYNC_IMAGE_MIMES: frozenset[str] = FACE_SCAN_IMAGE_MIMES
PHOTOS_SYNC_VIDEO_MIMES: frozenset[str] = FACE_SCAN_VIDEO_MIMES
PHOTOS_SYNC_MIMES: frozenset[str] = PHOTOS_SYNC_IMAGE_MIMES | PHOTOS_SYNC_VIDEO_MIMES

GALLERY_BUCKETS: tuple[str, ...] = ("in", "out", "all")
GALLERY_STATUSES: tuple[str, ...] = ("unsaved", "likely", "queued", "saved", "ignored", "all")
GALLERY_MEDIA_TYPES: tuple[str, ...] = ("all", "photo", "video")
GALLERY_SORTS: tuple[str, ...] = ("priority", "newest", "oldest", "largest")
TRIAGE_STATES: tuple[str, ...] = ("queued", "ignored", "clear")
_QUALITY_SORT_RANK: dict[str, int] = {"vault_better": 0, "same": 1, "photos_better": 2}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ASSET_UUID_RE = re.compile(r"^[A-Fa-f0-9-]{8,64}$")
_VISIBLE_MEDIA_MSG_SQL = (
    "(m.msg_type IN (1, 2, 3, 4, 5, 6, 8, 10, 11, 12, 14, 15, 38, 46, 59)"
    " OR COALESCE(m.text, '') != ''"
    " OR COALESCE(m.caption, '') != ''"
    " OR COALESCE(m.media_sha256, '') != ''"
    " OR COALESCE(m.media_rel_path, '') != ''"
    " OR COALESCE(m.link_title, '') != ''"
    " OR COALESCE(m.link_summary, '') != '')"
)


_MIME_TO_EXT: dict[str, str] = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/heic": ".heic",
    "image/heif": ".heif",
    "image/tiff": ".tiff",
    "image/bmp": ".bmp",
    "image/gif": ".gif",
    "video/mp4": ".mp4",
    "video/quicktime": ".mov",
    "video/x-m4v": ".m4v",
    "video/webm": ".webm",
    "video/3gpp": ".3gp",
    "video/x-matroska": ".mkv",
}


def _photos_index_script_path() -> Path:
    return _adapter_file("photos_library_index.sh")


def _photos_add_only_script_path() -> Path:
    return _adapter_file("photos_add_only.sh")


def read_add_only_script() -> str:
    """Return the raw contents of the strictly add-only Photos adapter script."""
    return _photos_add_only_script_path().read_text(encoding="utf-8")


def _extract_applescript_block(script_text: str) -> str:
    match = re.search(r"<<'APPLESCRIPT'[^\n]*\n(.*?)\nAPPLESCRIPT\b", script_text, flags=re.DOTALL)
    return match.group(1) if match else ""


ADD_ONLY_APPLESCRIPT: str = _extract_applescript_block(read_add_only_script())


def _build_ssh_cmd(ssh_host: str, remote_cmd: str) -> list[str]:
    return [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "--",
        ssh_host,
        remote_cmd,
    ]


def _build_photos_script_cmd(
    script_path: Path,
    args: Sequence[str],
    mode: str,
    ssh_host: str,
) -> list[str]:
    if mode == "local":
        return ["/bin/sh", str(script_path), *args]
    if mode == "ssh":
        script_text = script_path.read_text(encoding="utf-8")
        quoted_args = " ".join(shlex.quote(str(a)) for a in args)
        remote_cmd = (
            f"/bin/sh -c {shlex.quote(script_text)} {shlex.quote(script_path.name)} {quoted_args}"
        )
        return _build_ssh_cmd(ssh_host, remote_cmd)
    raise ValueError(f"Unsupported source mode: {mode!r}")


def _build_photos_index_cmd(
    action: str,
    mode: str,
    ssh_host: str,
    library_path: str,
    *extra_args: str,
) -> list[str]:
    return _build_photos_script_cmd(
        _photos_index_script_path(),
        (action, library_path, *extra_args),
        mode,
        ssh_host,
    )


def _default_index_runner(
    cmd: list[str],
    *,
    stdin_text: str | None = None,
    stdin_bytes: bytes | None = None,
    on_line: Callable[[str], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> tuple[int, str, str]:
    binary_mode = stdin_bytes is not None
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=not binary_mode,
        encoding=None if binary_mode else "utf-8",
        errors=None if binary_mode else "replace",
        bufsize=-1 if binary_mode else 1,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    err_chunks: list[str] = []
    done_evt = threading.Event()

    def _feed_stdin() -> None:
        try:
            if stdin_bytes is not None:
                proc.stdin.write(stdin_bytes)
                proc.stdin.flush()
            elif stdin_text:
                proc.stdin.write(stdin_text)
                proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except (OSError, ValueError):
                pass

    def _drain_stderr() -> None:
        try:
            for chunk in proc.stderr:
                if isinstance(chunk, bytes):
                    err_chunks.append(chunk.decode("utf-8", errors="replace"))
                else:
                    err_chunks.append(chunk)
        except OSError:
            pass

    def _watchdog() -> None:
        while not done_evt.wait(timeout=0.1):
            if should_stop is not None and should_stop():
                _terminate_adapter_proc(proc, grace_s=2.0)
                return

    stdin_thread = threading.Thread(target=_feed_stdin, daemon=True)
    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    watchdog_thread: threading.Thread | None = None
    stdin_thread.start()
    stderr_thread.start()
    if should_stop is not None:
        watchdog_thread = threading.Thread(target=_watchdog, daemon=True)
        watchdog_thread.start()

    collected_lines: list[str] = []
    try:
        for raw in proc.stdout:
            if should_stop is not None and should_stop():
                _terminate_adapter_proc(proc, grace_s=2.0)
                break
            line_str = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
            if on_line is not None:
                on_line(line_str)
            else:
                collected_lines.append(line_str)
        rc = proc.wait()
    finally:
        done_evt.set()
        stdin_thread.join(timeout=2.0)
        stderr_thread.join(timeout=2.0)
        if watchdog_thread is not None:
            watchdog_thread.join(timeout=2.0)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    return int(rc), "".join(collected_lines), "".join(err_chunks)


def _invoke_runner(
    runner: Callable[..., tuple[int, str, str]] | None,
    cmd: list[str],
    *,
    stdin_text: str | None = None,
    stdin_bytes: bytes | None = None,
    on_line: Callable[[str], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> tuple[int, str, str]:
    fn = runner or _default_index_runner
    if fn is _default_index_runner:
        return _default_index_runner(
            cmd,
            stdin_text=stdin_text,
            stdin_bytes=stdin_bytes,
            on_line=on_line,
            should_stop=should_stop,
        )
    if stdin_bytes is not None:
        try:
            return fn(
                cmd,
                stdin_bytes=stdin_bytes,
                on_line=on_line,
                should_stop=should_stop,
            )
        except TypeError:
            try:
                return fn(cmd, stdin_bytes=stdin_bytes)
            except TypeError:
                return fn(cmd, stdin_bytes)
    try:
        return fn(cmd, stdin_text=stdin_text, on_line=on_line, should_stop=should_stop)
    except TypeError:
        try:
            return fn(cmd, stdin_text)
        except TypeError:
            return fn(cmd)


def _ensure_enrich_ready(vault_dir: Path) -> None:
    if not has_enrich_db(vault_dir):
        init_enrich_db(vault_dir)
    else:
        ensure_enrich_migrated(vault_dir)


def _collect_vault_media_blobs(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Return disk-present photo/video blobs across vault.sqlite + live_desktop/vault.sqlite."""
    odir = resolve_overlay_dir(vault_dir, overlay_dir)
    merged: dict[str, dict[str, Any]] = {}
    allowed = tuple(sorted(PHOTOS_SYNC_MIMES))
    placeholders = ",".join("?" for _ in allowed)

    for base_dir in (vault_dir, odir):
        if base_dir is None or not (base_dir / "vault.sqlite").is_file():
            continue
        conn = connect_vault(base_dir, readonly=True)
        try:
            rows = conn.execute(
                f"""
                SELECT sha256, mime, ext, size, rel_disk_path
                FROM media_blobs
                WHERE rel_disk_path IS NOT NULL
                  AND LOWER(mime) IN ({placeholders})
                """,
                allowed,
            ).fetchall()
            for r in rows:
                sha = str(r["sha256"] or "").strip().lower()
                rel = str(r["rel_disk_path"] or "")
                if not sha or not rel:
                    continue
                disk_path = base_dir / "media" / rel
                if not disk_path.is_file():
                    continue
                if sha not in merged:
                    merged[sha] = {
                        "sha256": sha,
                        "mime": str(r["mime"] or "").lower(),
                        "ext": str(r["ext"] or ""),
                        "size": int(r["size"] or 0),
                        "path": str(disk_path),
                    }
        finally:
            conn.close()
    return merged


def _parse_int(raw: str, default: int = 0) -> int:
    try:
        return int(float(raw)) if raw else default
    except ValueError:
        return default


def _parse_float(raw: str, default: float = 0.0) -> float:
    try:
        return float(raw) if raw else default
    except ValueError:
        return default


def _parse_opt_float(raw: str) -> float | None:
    s = (raw or "").strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _same_mod_ts(a: float | None, b: float | None) -> bool:
    if a is None and b is None:
        return True
    if a is None or b is None:
        return False
    return abs(float(a) - float(b)) < 1e-6


def _parse_stat_line(stdout: str) -> tuple[int, int, int, int] | None:
    for line in (stdout or "").splitlines():
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) >= 5 and parts[0] == "STAT":
            return (
                _parse_int(parts[1]),
                _parse_int(parts[2]),
                _parse_int(parts[3]),
                _parse_int(parts[4]),
            )
    return None


def _parse_asset_line(raw_line: str) -> tuple[Any, ...] | None:
    parts = raw_line.rstrip("\r\n").split("\t")
    if len(parts) < 12 or parts[0] != "ASSET":
        return None
    uuid = parts[1].strip()
    if not uuid:
        return None
    kind = _parse_int(parts[2], 0)
    orig_size = _parse_int(parts[3], 0)
    width = _parse_int(parts[4], 0)
    height = _parse_int(parts[5], 0)
    duration_s = _parse_float(parts[6], 0.0)
    created_ts = _parse_opt_float(parts[7])
    mod_ts = _parse_opt_float(parts[8])
    is_trashed = 1 if _parse_int(parts[9], 0) else 0
    is_hidden = 1 if _parse_int(parts[10], 0) else 0
    rel_orig_path = parts[11].strip().lstrip("/")
    return (
        uuid,
        kind,
        orig_size,
        width,
        height,
        duration_s,
        created_ts,
        mod_ts,
        is_trashed,
        is_hidden,
        rel_orig_path,
    )


def _refresh_matches_conn(
    conn: sqlite3.Connection,
    library_id: str,
    vault_shas: set[str],
    now_ts: int,
) -> int:
    """Atomically rebuild exact matches in photos_asset_matches for library_id."""
    conn.execute(
        "DELETE FROM photos_asset_matches WHERE library_id = ? AND match_kind = 'exact'",
        (library_id,),
    )
    if not vault_shas:
        return 0
    rows = conn.execute(
        """
        SELECT asset_uuid, sha256
        FROM photos_library_assets
        WHERE library_id = ?
          AND is_trashed = 0
          AND is_hidden = 0
          AND sha256 IS NOT NULL
        """,
        (library_id,),
    ).fetchall()
    to_insert: list[tuple[str, str, str, str, float, int]] = []
    for r in rows:
        sha = str(r["sha256"] or "").strip().lower()
        if sha in vault_shas:
            to_insert.append((sha, library_id, str(r["asset_uuid"]), "exact", 0.0, now_ts))
    if to_insert:
        conn.executemany(
            """
            INSERT INTO photos_asset_matches
                (sha256, library_id, asset_uuid, match_kind, distance, checked_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(sha256, library_id, asset_uuid) DO UPDATE SET
                match_kind = excluded.match_kind,
                distance = excluded.distance,
                checked_at = excluded.checked_at
            """,
            to_insert,
        )
        exact_shas = sorted({row[0] for row in to_insert})
        for start in range(0, len(exact_shas), 500):
            chunk = exact_shas[start : start + 500]
            ph = ",".join("?" for _ in chunk)
            conn.execute(
                f"DELETE FROM photos_asset_matches WHERE library_id = ? AND match_kind = 'visual' AND sha256 IN ({ph})",
                (library_id, *chunk),
            )
    return len({row[0] for row in to_insert})


def _auto_clear_queued_triage_conn(
    conn: sqlite3.Connection,
    required_library_ids: set[str],
) -> int:
    """Delete queued triage rows only when saved in ALL configured libraries."""
    if not required_library_ids:
        return 0
    queued_rows = conn.execute(
        "SELECT sha256 FROM photos_media_triage WHERE state = 'queued'"
    ).fetchall()
    if not queued_rows:
        return 0
    queued_shas = [str(r["sha256"]) for r in queued_rows]
    req_list = sorted(required_library_ids)
    lib_ph = ",".join("?" for _ in req_list)
    to_clear: list[str] = []

    for start in range(0, len(queued_shas), 400):
        chunk = queued_shas[start : start + 400]
        sha_ph = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"""
            SELECT m.sha256, COUNT(DISTINCT m.library_id) AS lib_cnt
            FROM photos_asset_matches m
            JOIN photos_library_assets a
              ON a.library_id = m.library_id AND a.asset_uuid = m.asset_uuid
            WHERE m.sha256 IN ({sha_ph})
              AND m.library_id IN ({lib_ph})
              AND m.match_kind = 'exact'
              AND a.is_trashed = 0
              AND a.is_hidden = 0
            GROUP BY m.sha256
            """,
            (*chunk, *req_list),
        ).fetchall()
        for r in rows:
            if int(r["lib_cnt"] or 0) >= len(required_library_ids):
                to_clear.append(str(r["sha256"]))

    if to_clear:
        conn.executemany(
            "DELETE FROM photos_media_triage WHERE sha256 = ? AND state = 'queued'",
            [(sha,) for sha in to_clear],
        )
    return len(to_clear)


def _find_unhashed_candidates_conn(
    conn: sqlite3.Connection,
    library_id: str,
    vault_sizes: Sequence[int],
) -> list[tuple[str, str]]:
    if not vault_sizes:
        return []
    out: list[tuple[str, str]] = []
    for start in range(0, len(vault_sizes), 500):
        chunk = list(vault_sizes[start : start + 500])
        ph = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"""
            SELECT asset_uuid, rel_orig_path
            FROM photos_library_assets
            WHERE library_id = ?
              AND is_trashed = 0
              AND is_hidden = 0
              AND sha256 IS NULL
              AND orig_size IN ({ph})
              AND rel_orig_path != ''
            ORDER BY asset_uuid
            """,
            (library_id, *chunk),
        ).fetchall()
        for r in rows:
            out.append((str(r["asset_uuid"]), str(r["rel_orig_path"])))
    return out


def check_active_photos_library(
    mode: str,
    ssh_host: str,
    library_path: str,
    *,
    runner: Callable[..., tuple[int, str, str]] | None = None,
) -> str:
    """Check whether Photos.app currently has the target library open."""
    try:
        norm_mode, norm_host, norm_path = _validate_photos_source_config(mode, ssh_host, library_path)
    except ValueError:
        return "unknown"

    cmd = _build_photos_script_cmd(
        _photos_add_only_script_path(),
        ("check-active", norm_path),
        norm_mode,
        norm_host,
    )
    try:
        rc, stdout, _ = _invoke_runner(runner, cmd)
    except Exception:
        return "unknown"

    if rc != 0:
        return "unknown"
    for line in (stdout or "").splitlines():
        token = line.strip()
        if token == "ACTIVE_OK":
            return "active"
        if token == "PHOTOS_NOT_RUNNING":
            return "not_running"
        if token == "DIFFERENT_LIBRARY_OPEN":
            return "different_library"
    return "unknown"


def test_library(
    mode: str,
    ssh_host: str,
    library_path: str,
    *,
    runner: Callable[..., tuple[int, str, str]] | None = None,
) -> dict[str, Any]:
    """Test reachability and readability of a local or SSH Apple Photos library."""
    try:
        norm_mode, norm_host, norm_path = _validate_photos_source_config(mode, ssh_host, library_path)
    except ValueError as exc:
        return {
            "ok": False,
            "reachable": False,
            "readable": False,
            "asset_count": 0,
            "db_mtime": 0,
            "db_size": 0,
            "error_code": "invalid_config",
            "error_hint": str(exc),
        }

    cmd = _build_photos_index_cmd("test", norm_mode, norm_host, norm_path)
    try:
        rc, stdout, stderr = _invoke_runner(runner, cmd)
    except Exception as exc:
        return {
            "ok": False,
            "reachable": False,
            "readable": False,
            "asset_count": 0,
            "db_mtime": 0,
            "db_size": 0,
            "error_code": "host_unreachable" if norm_mode == "ssh" else "sqlite_error",
            "error_hint": str(exc),
        }

    if rc == 0:
        for line in (stdout or "").splitlines():
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) >= 4 and parts[0] == "OK":
                return {
                    "ok": True,
                    "reachable": True,
                    "readable": True,
                    "asset_count": _parse_int(parts[1], 0),
                    "db_mtime": _parse_int(parts[2], 0),
                    "db_size": _parse_int(parts[3], 0),
                    "active_in_photos": check_active_photos_library(
                        norm_mode,
                        norm_host,
                        norm_path,
                        runner=runner,
                    ),
                    "error_code": None,
                    "error_hint": "",
                }

    code, reachable, hint = _classify_extract_error(norm_mode, norm_host, norm_path, rc, stderr)
    return {
        "ok": False,
        "reachable": reachable,
        "readable": False,
        "asset_count": 0,
        "db_mtime": 0,
        "db_size": 0,
        "error_code": code,
        "error_hint": hint,
    }


def open_photos_asset_in_app(
    library: Mapping[str, Any],
    asset_uuid: str,
    *,
    runner: Callable[..., tuple[int, str, str]] | None = None,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Focus/spotlight an existing Apple Photos asset inside Photos.app (local or via SSH)."""
    uuid_clean = str(asset_uuid or "").strip()
    if not _ASSET_UUID_RE.fullmatch(uuid_clean):
        return {
            "ok": False,
            "status": 400,
            "error_code": "invalid_asset_uuid",
            "error": "Invalid asset UUID.",
        }

    try:
        mode, ssh_host, norm_path = _validate_photos_source_config(
            str(library.get("mode") or ""),
            str(library.get("ssh_host") or ""),
            str(library.get("library_path") or ""),
        )
    except ValueError as exc:
        return {
            "ok": False,
            "status": 400,
            "error_code": "invalid_config",
            "error": str(exc),
        }

    lib_id = str(library.get("id") or photos_library_id(mode, ssh_host, norm_path))
    cmd = _build_photos_index_cmd("open-asset", mode, ssh_host, norm_path, uuid_clean)
    deadline = time.monotonic() + max(0.5, float(timeout_s))
    timed_out = False

    def _timeout_stop() -> bool:
        nonlocal timed_out
        if time.monotonic() >= deadline:
            timed_out = True
            return True
        return False

    try:
        rc, stdout, stderr = _invoke_runner(
            runner,
            cmd,
            should_stop=_timeout_stop if timeout_s > 0 else None,
        )
    except Exception as exc:
        if mode == "ssh":
            return {
                "ok": False,
                "status": 503,
                "error_code": "host_unreachable",
                "error": str(exc),
            }
        return {
            "ok": False,
            "status": 502,
            "error_code": "photos_open_failed",
            "error": str(exc),
        }

    if timed_out:
        if mode == "ssh":
            return {
                "ok": False,
                "status": 503,
                "error_code": "host_unreachable",
                "error": f"Timed out connecting to {ssh_host}.",
            }
        return {
            "ok": False,
            "status": 502,
            "error_code": "timeout",
            "error": "Timed out opening asset in Photos.",
        }

    if rc != 0:
        code, reachable, hint = _classify_extract_error(mode, ssh_host, norm_path, rc, stderr)
        if not reachable or code == "host_unreachable":
            return {
                "ok": False,
                "status": 503,
                "error_code": "host_unreachable",
                "error": hint,
            }
        low_err = (stderr or "").lower()
        if rc == 2 or "invalid_uuid" in low_err:
            return {
                "ok": False,
                "status": 400,
                "error_code": "invalid_asset_uuid",
                "error": (stderr or "").strip() or "Invalid asset UUID.",
            }
        if any(
            tok in low_err
            for tok in ("can't get media item", "not found", "missing", "does not exist")
        ):
            return {
                "ok": False,
                "status": 404,
                "error_code": "not_found",
                "error": (stderr or "").strip() or hint,
            }
        return {
            "ok": False,
            "status": 502,
            "error_code": code if code != "sqlite_error" else "photos_open_failed",
            "error": (stderr or "").strip() or hint,
        }

    for line in (stdout or "").splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                parsed = json.loads(s)
            except Exception:
                parsed = None
            if isinstance(parsed, dict) and parsed.get("ok") is False:
                return {
                    "ok": False,
                    "status": 502,
                    "error_code": str(parsed.get("error_code") or "photos_open_failed"),
                    "error": str(parsed.get("error") or "Failed to open asset in Photos."),
                }

    return {
        "ok": True,
        "library_id": lib_id,
        "asset_uuid": uuid_clean,
    }


def sync_library(
    vault_dir: Path,
    library: Mapping[str, Any],
    *,
    all_library_ids: Sequence[str] | None = None,
    last_stat: tuple[int, int, int, int] | None = None,
    force: bool = False,
    overlay_dir: Path | None = None,
    runner: Callable[..., tuple[int, str, str]] | None = None,
    should_stop: Callable[[], bool] | None = None,
    hash_chunk_size: int = 200,
) -> dict[str, Any]:
    """Incrementally index one Apple Photos library and match exact SHA-256 against Vault blobs."""
    raw_mode = str(library.get("mode") or "")
    raw_host = str(library.get("ssh_host") or "")
    raw_path = str(library.get("library_path") or "")
    try:
        mode, ssh_host, library_path = _validate_photos_source_config(raw_mode, raw_host, raw_path)
    except ValueError as exc:
        lib_id = str(library.get("id") or "")
        return {
            "ok": False,
            "library_id": lib_id,
            "offline": False,
            "error_code": "invalid_config",
            "error_hint": str(exc),
        }

    lib_id = str(library.get("id") or "").strip() or photos_library_id(mode, ssh_host, library_path)
    label = str(library.get("label") or "").strip() or Path(library_path.rstrip("/")).name or "Apple Photos"
    required_ids = {str(x).strip() for x in (all_library_ids or [lib_id]) if str(x).strip()}
    if not required_ids:
        required_ids = {lib_id}

    _ensure_enrich_ready(vault_dir)

    # Step 1: stat Photos.sqlite (+ WAL).
    stat_cmd = _build_photos_index_cmd("stat", mode, ssh_host, library_path)
    try:
        rc, stdout, stderr = _invoke_runner(runner, stat_cmd, should_stop=should_stop)
    except Exception as exc:
        return {
            "ok": False,
            "library_id": lib_id,
            "label": label,
            "offline": mode == "ssh",
            "error_code": "host_unreachable" if mode == "ssh" else "sqlite_error",
            "error_hint": str(exc),
        }

    if should_stop is not None and should_stop():
        return {"ok": False, "library_id": lib_id, "label": label, "cancelled": True, "offline": False}

    stat_fp = _parse_stat_line(stdout) if rc == 0 else None
    if rc != 0 or stat_fp is None:
        code, reachable, hint = _classify_extract_error(mode, ssh_host, library_path, rc, stderr)
        return {
            "ok": False,
            "library_id": lib_id,
            "label": label,
            "offline": not reachable,
            "error_code": code,
            "error_hint": hint,
        }

    blobs = _collect_vault_media_blobs(vault_dir, overlay_dir=overlay_dir)
    vault_shas = set(blobs.keys())
    vault_sizes = sorted({info["size"] for info in blobs.values() if info["size"] > 0})
    now_ts = int(time.time())

    # Check if we can skip full `list` when stat fingerprint is unchanged.
    skip_list = False
    if not force and last_stat is not None and stat_fp == last_stat:
        skip_list = True

    pruned_count = 0
    upserted_count = 0
    assets_total = 0

    if not skip_list:
        # Step 2: stream `list` and upsert/prune in a transaction.
        list_cmd = _build_photos_index_cmd("list", mode, ssh_host, library_path)
        parsed_assets: list[tuple[Any, ...]] = []
        streamed_any = False

        def _on_list_line(line: str) -> None:
            nonlocal streamed_any
            streamed_any = True
            parsed = _parse_asset_line(line)
            if parsed is not None:
                parsed_assets.append(parsed)

        try:
            rc, stdout, stderr = _invoke_runner(
                runner,
                list_cmd,
                on_line=_on_list_line,
                should_stop=should_stop,
            )
        except Exception as exc:
            return {
                "ok": False,
                "library_id": lib_id,
                "label": label,
                "offline": mode == "ssh",
                "error_code": "host_unreachable" if mode == "ssh" else "sqlite_error",
                "error_hint": str(exc),
            }

        if not streamed_any and stdout:
            for line in stdout.splitlines():
                if should_stop is not None and should_stop():
                    break
                parsed = _parse_asset_line(line)
                if parsed is not None:
                    parsed_assets.append(parsed)

        if should_stop is not None and should_stop():
            return {"ok": False, "library_id": lib_id, "label": label, "cancelled": True, "offline": False}

        if rc != 0:
            code, reachable, hint = _classify_extract_error(mode, ssh_host, library_path, rc, stderr)
            return {
                "ok": False,
                "library_id": lib_id,
                "label": label,
                "offline": not reachable,
                "error_code": code,
                "error_hint": hint,
            }

        conn = connect_enrich(vault_dir, readonly=False)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("BEGIN IMMEDIATE")
            existing_rows = conn.execute(
                """
                SELECT asset_uuid, mod_ts, orig_size, sha256
                FROM photos_library_assets
                WHERE library_id = ?
                """,
                (lib_id,),
            ).fetchall()
            existing_map: dict[str, tuple[float | None, int, str | None]] = {
                str(r["asset_uuid"]): (
                    float(r["mod_ts"]) if r["mod_ts"] is not None else None,
                    int(r["orig_size"] or 0),
                    str(r["sha256"]) if r["sha256"] else None,
                )
                for r in existing_rows
            }

            upsert_params: list[tuple[Any, ...]] = []
            seen_uuids: set[str] = set()
            for item in parsed_assets:
                (
                    uuid,
                    kind,
                    orig_size,
                    width,
                    height,
                    duration_s,
                    created_ts,
                    mod_ts,
                    is_trashed,
                    is_hidden,
                    rel_orig_path,
                ) = item
                if uuid in seen_uuids:
                    continue
                seen_uuids.add(uuid)
                prev = existing_map.get(uuid)
                kept_sha: str | None = None
                if prev is not None:
                    prev_mod, prev_size, prev_sha = prev
                    if prev_sha and prev_size == orig_size and _same_mod_ts(prev_mod, mod_ts):
                        kept_sha = prev_sha
                upsert_params.append(
                    (
                        lib_id,
                        uuid,
                        kind,
                        orig_size,
                        width,
                        height,
                        duration_s,
                        created_ts,
                        mod_ts,
                        rel_orig_path,
                        kept_sha,
                        is_trashed,
                        is_hidden,
                        now_ts,
                    )
                )

            if upsert_params:
                conn.executemany(
                    """
                    INSERT INTO photos_library_assets (
                        library_id, asset_uuid, media_kind, orig_size, width, height,
                        duration_s, created_ts, mod_ts, rel_orig_path, sha256,
                        is_trashed, is_hidden, synced_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(library_id, asset_uuid) DO UPDATE SET
                        media_kind = excluded.media_kind,
                        orig_size = excluded.orig_size,
                        width = excluded.width,
                        height = excluded.height,
                        duration_s = excluded.duration_s,
                        created_ts = excluded.created_ts,
                        mod_ts = excluded.mod_ts,
                        rel_orig_path = excluded.rel_orig_path,
                        sha256 = excluded.sha256,
                        dhash_hex = CASE
                            WHEN excluded.mod_ts IS NOT NULL
                             AND photos_library_assets.mod_ts IS NOT NULL
                             AND excluded.mod_ts != photos_library_assets.mod_ts
                            THEN NULL
                            ELSE photos_library_assets.dhash_hex
                        END,
                        color_sig = CASE
                            WHEN excluded.mod_ts IS NOT NULL
                             AND photos_library_assets.mod_ts IS NOT NULL
                             AND excluded.mod_ts != photos_library_assets.mod_ts
                            THEN NULL
                            ELSE photos_library_assets.color_sig
                        END,
                        visual_checked_at = CASE
                            WHEN excluded.mod_ts IS NOT NULL
                             AND photos_library_assets.mod_ts IS NOT NULL
                             AND excluded.mod_ts != photos_library_assets.mod_ts
                            THEN NULL
                            ELSE photos_library_assets.visual_checked_at
                        END,
                        is_trashed = excluded.is_trashed,
                        is_hidden = excluded.is_hidden,
                        synced_at = excluded.synced_at
                    """,
                    upsert_params,
                )
            upserted_count = len(upsert_params)

            pruned = sorted(set(existing_map.keys()) - seen_uuids)
            if pruned:
                for start in range(0, len(pruned), 500):
                    chunk = pruned[start : start + 500]
                    ph = ",".join("?" for _ in chunk)
                    conn.execute(
                        f"DELETE FROM photos_library_assets WHERE library_id = ? AND asset_uuid IN ({ph})",
                        (lib_id, *chunk),
                    )
                pruned_count = len(pruned)

            conn.commit()
        finally:
            conn.close()

    # Step 4: find unhashed candidate rows matching Vault blob sizes.
    conn = connect_enrich(vault_dir, readonly=False)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        candidates = _find_unhashed_candidates_conn(conn, lib_id, vault_sizes)
    finally:
        conn.close()

    # Step 5: hash size-matched candidates in cancellable chunks.
    hashed_count = 0
    if candidates:
        chunk_sz = max(1, int(hash_chunk_size))
        hash_cmd = _build_photos_index_cmd("hash", mode, ssh_host, library_path)
        for start in range(0, len(candidates), chunk_sz):
            if should_stop is not None and should_stop():
                return {
                    "ok": False,
                    "library_id": lib_id,
                    "label": label,
                    "cancelled": True,
                    "offline": False,
                    "hashed": hashed_count,
                }
            chunk = candidates[start : start + chunk_sz]
            stdin_payload = "".join(f"{uuid}\t{rel}\n" for uuid, rel in chunk)
            try:
                rc, stdout, stderr = _invoke_runner(
                    runner,
                    hash_cmd,
                    stdin_text=stdin_payload,
                    should_stop=should_stop,
                )
            except Exception as exc:
                return {
                    "ok": False,
                    "library_id": lib_id,
                    "label": label,
                    "offline": mode == "ssh",
                    "error_code": "host_unreachable" if mode == "ssh" else "sqlite_error",
                    "error_hint": str(exc),
                }

            if should_stop is not None and should_stop():
                return {
                    "ok": False,
                    "library_id": lib_id,
                    "label": label,
                    "cancelled": True,
                    "offline": False,
                    "hashed": hashed_count,
                }

            if rc != 0:
                code, reachable, hint = _classify_extract_error(mode, ssh_host, library_path, rc, stderr)
                return {
                    "ok": False,
                    "library_id": lib_id,
                    "label": label,
                    "offline": not reachable,
                    "error_code": code,
                    "error_hint": hint,
                }

            updates: list[tuple[str, int, str, str]] = []
            for line in (stdout or "").splitlines():
                parts = line.rstrip("\r\n").split("\t")
                if len(parts) >= 3 and parts[0] == "HASH":
                    uuid = parts[1].strip()
                    digest = parts[2].strip().lower()
                    if uuid and _SHA256_RE.match(digest):
                        updates.append((digest, now_ts, lib_id, uuid))

            if updates:
                conn = connect_enrich(vault_dir, readonly=False)
                try:
                    conn.execute("PRAGMA foreign_keys = ON")
                    conn.execute("BEGIN IMMEDIATE")
                    conn.executemany(
                        """
                        UPDATE photos_library_assets
                        SET sha256 = ?, synced_at = ?
                        WHERE library_id = ? AND asset_uuid = ?
                        """,
                        updates,
                    )
                    conn.commit()
                finally:
                    conn.close()
                hashed_count += len(updates)

    # Step 6 & 7: refresh matches + auto-clear queued triage if saved in ALL configured libraries.
    conn = connect_enrich(vault_dir, readonly=False)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        matched_count = _refresh_matches_conn(conn, lib_id, vault_shas, now_ts)
        cleared_triage = _auto_clear_queued_triage_conn(conn, required_ids)
        row_cnt = conn.execute(
            "SELECT COUNT(*) FROM photos_library_assets WHERE library_id = ? AND is_trashed = 0 AND is_hidden = 0",
            (lib_id,),
        ).fetchone()
        assets_total = int(row_cnt[0] or 0) if row_cnt else 0
        conn.commit()
    finally:
        conn.close()

    return {
        "ok": True,
        "library_id": lib_id,
        "label": label,
        "offline": False,
        "skipped_list": skip_list,
        "stat": stat_fp,
        "assets_total": assets_total,
        "upserted": upserted_count,
        "pruned": pruned_count,
        "hashed": hashed_count,
        "matched": matched_count,
        "cleared_triage": cleared_triage,
        "synced_at": now_ts,
    }


def rematch_local(
    vault_dir: Path,
    *,
    library_ids: Sequence[str] | None = None,
    overlay_dir: Path | None = None,
) -> dict[str, int]:
    """Fast (<1s) refresh of photos_asset_matches against current Vault blobs without touching Photos.sqlite."""
    if not has_enrich_db(vault_dir):
        return {"matched": 0, "cleared_triage": 0, "libraries": 0}
    ensure_enrich_migrated(vault_dir)

    blobs = _collect_vault_media_blobs(vault_dir, overlay_dir=overlay_dir)
    vault_shas = set(blobs.keys())
    now_ts = int(time.time())

    conn = connect_enrich(vault_dir, readonly=False)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        if library_ids is not None:
            target_libs = list(dict.fromkeys(str(x).strip() for x in library_ids if str(x).strip()))
        else:
            rows = conn.execute(
                "SELECT DISTINCT library_id FROM photos_library_assets"
            ).fetchall()
            target_libs = [str(r[0]) for r in rows]

        total_matched = 0
        for lib_id in target_libs:
            total_matched += _refresh_matches_conn(conn, lib_id, vault_shas, now_ts)

        required_ids = {str(x).strip() for x in (library_ids or []) if str(x).strip()}
        cleared_triage = _auto_clear_queued_triage_conn(conn, required_ids)
        conn.commit()
    finally:
        conn.close()

    return {
        "matched": total_matched,
        "cleared_triage": cleared_triage,
        "libraries": len(target_libs),
    }


def set_media_triage(
    vault_dir: Path,
    shas: Sequence[str],
    state: str,
) -> dict[str, Any]:
    """Set ('queued' | 'ignored') or 'clear' triage state for one or more media SHA-256 hashes."""
    norm_state = str(state or "").strip().lower()
    if norm_state not in TRIAGE_STATES:
        raise ValueError(f"state must be one of {TRIAGE_STATES}; got {state!r}")

    norm_shas: list[str] = []
    seen: set[str] = set()
    for raw in shas:
        s = str(raw or "").strip().lower()
        if not s:
            continue
        if not _SHA256_RE.match(s):
            raise ValueError(f"Invalid SHA-256 hash: {raw!r}")
        if s not in seen:
            seen.add(s)
            norm_shas.append(s)

    if not norm_shas:
        return {"ok": True, "state": norm_state, "updated": 0}

    _ensure_enrich_ready(vault_dir)
    now_ts = int(time.time())
    conn = connect_enrich(vault_dir, readonly=False)
    try:
        conn.execute("BEGIN IMMEDIATE")
        if norm_state == "clear":
            for start in range(0, len(norm_shas), 500):
                chunk = norm_shas[start : start + 500]
                ph = ",".join("?" for _ in chunk)
                conn.execute(
                    f"DELETE FROM photos_media_triage WHERE sha256 IN ({ph})",
                    chunk,
                )
        else:
            conn.executemany(
                """
                INSERT INTO photos_media_triage(sha256, state, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    state = excluded.state,
                    updated_at = excluded.updated_at
                """,
                [(sha, norm_state, now_ts) for sha in norm_shas],
            )
        conn.commit()
    finally:
        conn.close()

    return {"ok": True, "state": norm_state, "updated": len(norm_shas)}


def _has_photos_sync_tables(conn: sqlite3.Connection) -> bool:
    rows = conn.execute(
        """
        SELECT name FROM sqlite_master
        WHERE type = 'table'
          AND name IN ('photos_library_assets', 'photos_asset_matches', 'photos_media_triage')
        """
    ).fetchall()
    return len(rows) == 3


def _has_table(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def _has_column(conn: sqlite3.Connection, table_name: str, column_name: str) -> bool:
    cols = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return any(str(r[1]) == column_name for r in cols)


def get_media_triage_map(
    vault_dir: Path,
    shas: Sequence[str] | None = None,
) -> dict[str, str]:
    """Return {sha256: 'queued' | 'ignored'} from enrich.sqlite."""
    if not has_enrich_db(vault_dir):
        return {}
    conn = connect_enrich(vault_dir, readonly=True)
    try:
        if not _has_photos_sync_tables(conn):
            return {}
        out: dict[str, str] = {}
        if shas is None:
            rows = conn.execute("SELECT sha256, state FROM photos_media_triage").fetchall()
            for r in rows:
                out[str(r["sha256"])] = str(r["state"])
            return out

        uniq = sorted({str(s).strip().lower() for s in shas if s and str(s).strip()})
        for start in range(0, len(uniq), 500):
            chunk = uniq[start : start + 500]
            ph = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT sha256, state FROM photos_media_triage WHERE sha256 IN ({ph})",
                chunk,
            ).fetchall()
            for r in rows:
                out[str(r["sha256"])] = str(r["state"])
        return out
    finally:
        conn.close()


def get_media_photos_status_map(
    vault_dir: Path,
    shas: Sequence[str],
    libraries: Sequence[Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Return {sha256: {'photos_saved_libraries': [{id, label}], 'photos_visual_matches': [...], 'photos_triage': state|None}}."""
    uniq = sorted({str(s).strip().lower() for s in shas if s and str(s).strip()})
    out: dict[str, dict[str, Any]] = {
        sha: {"photos_saved_libraries": [], "photos_visual_matches": [], "photos_triage": None}
        for sha in uniq
    }
    if not uniq or not has_enrich_db(vault_dir):
        return out

    lib_order: list[tuple[str, str]] = []
    lib_id_set: set[str] = set()
    lib_rank: dict[str, int] = {}
    lib_label_map: dict[str, str] = {}
    for lib in libraries:
        lid = str(lib.get("id") or "").strip()
        if not lid or lid in lib_id_set:
            continue
        lib_id_set.add(lid)
        label = str(lib.get("label") or lid)
        lib_rank[lid] = len(lib_order)
        lib_label_map[lid] = label
        lib_order.append((lid, label))

    conn = connect_enrich(vault_dir, readonly=True)
    try:
        if not _has_photos_sync_tables(conn):
            return out

        exact_libs_by_sha: dict[str, set[str]] = {}
        visual_rows_by_sha: dict[str, list[dict[str, Any]]] = {}
        if lib_order:
            lib_ph = ",".join("?" for _ in lib_order)
            lib_ids = [lid for lid, _ in lib_order]
            for start in range(0, len(uniq), 400):
                chunk = uniq[start : start + 400]
                sha_ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT m.sha256, m.library_id, m.asset_uuid, m.match_kind, m.distance,
                           a.width, a.height, a.orig_size, COALESCE(a.duration_s, 0.0) AS duration_s,
                           a.created_ts, a.media_kind
                    FROM photos_asset_matches m
                    JOIN photos_library_assets a
                      ON a.library_id = m.library_id AND a.asset_uuid = m.asset_uuid
                    WHERE m.sha256 IN ({sha_ph})
                      AND m.library_id IN ({lib_ph})
                      AND a.is_trashed = 0
                      AND a.is_hidden = 0
                    """,
                    (*chunk, *lib_ids),
                ).fetchall()
                for r in rows:
                    sha = str(r["sha256"])
                    lid = str(r["library_id"])
                    mkind = str(r["match_kind"] or "")
                    if mkind == "exact":
                        exact_libs_by_sha.setdefault(sha, set()).add(lid)
                    elif mkind == "visual":
                        raw_created = float(r["created_ts"]) if r["created_ts"] is not None else None
                        # Apple Photos ZDATECREATED is CoreData seconds since 2001-01-01.
                        created_unix = (
                            (raw_created + 978307200.0)
                            if (raw_created is not None and raw_created < 978307200.0)
                            else raw_created
                        )
                        visual_rows_by_sha.setdefault(sha, []).append(
                            {
                                "library_id": lid,
                                "library_label": lib_label_map.get(lid, lid),
                                "asset_uuid": str(r["asset_uuid"]),
                                "width": int(r["width"] or 0),
                                "height": int(r["height"] or 0),
                                "orig_size": int(r["orig_size"] or 0),
                                "duration_s": float(r["duration_s"] or 0.0),
                                "created_ts": created_unix,
                                "distance": float(r["distance"] or 0.0),
                                "media_kind": int(r["media_kind"] or 0),
                            }
                        )

        triage_by_sha: dict[str, str] = {}
        for start in range(0, len(uniq), 500):
            chunk = uniq[start : start + 500]
            sha_ph = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT sha256, state FROM photos_media_triage WHERE sha256 IN ({sha_ph})",
                chunk,
            ).fetchall()
            for r in rows:
                triage_by_sha[str(r["sha256"])] = str(r["state"])

        for sha in uniq:
            exact_ids = exact_libs_by_sha.get(sha, set())
            saved_libs = [
                {"id": lid, "label": label}
                for lid, label in lib_order
                if lid in exact_ids
            ]
            # Exact match ALWAYS wins over visual match in the same library.
            v_matches = [
                vm for vm in visual_rows_by_sha.get(sha, ()) if vm["library_id"] not in exact_ids
            ]
            v_matches.sort(
                key=lambda vm: (vm["distance"], lib_rank.get(vm["library_id"], 0), vm["asset_uuid"])
            )
            out[sha] = {
                "photos_saved_libraries": saved_libs,
                "photos_visual_matches": v_matches,
                "photos_triage": triage_by_sha.get(sha),
            }
        return out
    finally:
        conn.close()


def _load_face_annotations(
    vault_dir: Path,
    shas: Sequence[str],
    *,
    engine: str = FACE_TOKEN_ENGINE,
) -> tuple[dict[str, int], dict[str, list[dict[str, str]]], dict[str, set[str]]]:
    """Return (face_counts_by_sha, named_people_by_sha, all_matched_uuids_by_sha)."""
    face_counts: dict[str, int] = {}
    named_people: dict[str, list[dict[str, str]]] = {}
    all_matched_uuids: dict[str, set[str]] = {}
    if not shas or not has_enrich_db(vault_dir):
        return face_counts, named_people, all_matched_uuids

    conn = connect_enrich(vault_dir, readonly=True)
    try:
        tbls = {
            str(r[0])
            for r in conn.execute(
                """
                SELECT name FROM sqlite_master
                WHERE type = 'table' AND name IN ('media_faces', 'media_face_matches', 'photos_people')
                """
            ).fetchall()
        }
        if "media_faces" in tbls:
            for start in range(0, len(shas), 500):
                chunk = shas[start : start + 500]
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT sha256, MAX(frame_cnt) AS face_count
                    FROM (
                        SELECT sha256, COALESCE(frame_idx, -1) AS fkey, COUNT(*) AS frame_cnt
                        FROM media_faces
                        WHERE engine = ? AND sha256 IN ({ph})
                        GROUP BY sha256, COALESCE(frame_idx, -1)
                    )
                    GROUP BY sha256
                    """,
                    (engine, *chunk),
                ).fetchall()
                for r in rows:
                    face_counts[str(r["sha256"])] = int(r["face_count"] or 0)

        if {"media_face_matches", "photos_people"}.issubset(tbls):
            seen_named: dict[str, set[str]] = {}
            for start in range(0, len(shas), 500):
                chunk = shas[start : start + 500]
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT DISTINCT m.sha256, m.person_uuid,
                           COALESCE(NULLIF(TRIM(p.display_name), ''), NULLIF(TRIM(p.full_name), ''), '') AS name
                    FROM media_face_matches m
                    LEFT JOIN photos_people p
                      ON p.person_uuid = m.person_uuid AND p.engine = m.engine
                    WHERE m.engine = ? AND m.sha256 IN ({ph})
                    """,
                    (engine, *chunk),
                ).fetchall()
                for r in rows:
                    sha = str(r["sha256"])
                    puuid = str(r["person_uuid"] or "").strip()
                    if not puuid:
                        continue
                    all_matched_uuids.setdefault(sha, set()).add(puuid)
                    dname = str(r["name"] or "").strip()
                    if dname:
                        if puuid not in seen_named.setdefault(sha, set()):
                            seen_named[sha].add(puuid)
                            named_people.setdefault(sha, []).append(
                                {"person_uuid": puuid, "display_name": dname}
                            )
            for plist in named_people.values():
                plist.sort(key=lambda item: (item["display_name"].lower(), item["person_uuid"]))
        return face_counts, named_people, all_matched_uuids
    finally:
        conn.close()


def _aggregate_vault_media_items(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Aggregate photo/video blobs with earliest-message IN/OUT bucket and latest metadata."""
    blobs = _collect_vault_media_blobs(vault_dir, overlay_dir=overlay_dir)
    if not blobs:
        return {}

    odir = resolve_overlay_dir(vault_dir, overlay_dir)
    chat_names: dict[str, str] = {}
    seen_msgs: set[tuple[str, str]] = set()
    agg: dict[str, dict[str, Any]] = {}

    for layer_idx, base_dir in enumerate((vault_dir, odir)):
        if base_dir is None or not (base_dir / "vault.sqlite").is_file():
            continue
        id_sign = 1 if layer_idx == 0 else -1
        conn = connect_vault(base_dir, readonly=True)
        try:
            for cr in conn.execute("SELECT chat_jid, display_name FROM chats").fetchall():
                cjid = str(cr["chat_jid"] or "")
                cname = str(cr["display_name"] or "").strip()
                if cjid and cname and cjid not in chat_names:
                    chat_names[cjid] = cname

            rows = conn.execute(
                f"""
                SELECT m.id, m.chat_jid, m.stanza_id, m.sent_ts, m.is_from_me,
                       m.caption, m.media_sha256, m.media_filename, m.media_duration_s
                FROM messages m
                WHERE m.media_sha256 IS NOT NULL
                  AND {_VISIBLE_MEDIA_MSG_SQL}
                """
            ).fetchall()
            for r in rows:
                sha = str(r["media_sha256"] or "").strip().lower()
                if sha not in blobs:
                    continue
                cjid = str(r["chat_jid"] or "")
                stanza_id = str(r["stanza_id"] or "")
                msg_key = (cjid, stanza_id)
                if stanza_id and msg_key in seen_msgs:
                    continue
                if stanza_id:
                    seen_msgs.add(msg_key)

                signed_id = id_sign * int(r["id"])
                raw_ts = r["sent_ts"]
                sent_ts = float(raw_ts) if raw_ts is not None else None
                early_key = (0 if sent_ts is not None else 1, sent_ts if sent_ts is not None else 0.0, signed_id)
                late_key = (1 if sent_ts is not None else 0, sent_ts if sent_ts is not None else 0.0, signed_id)
                is_from_me = 1 if int(r["is_from_me"] or 0) == 1 else 0
                caption = str(r["caption"] or "").strip()
                filename = str(r["media_filename"] or "").strip()
                duration_s = float(r["media_duration_s"] or 0.0) if r["media_duration_s"] is not None else 0.0

                entry = agg.get(sha)
                if entry is None:
                    b = blobs[sha]
                    mime = b["mime"]
                    entry = {
                        "sha256": sha,
                        "mime": mime,
                        "media_type": "video" if mime in PHOTOS_SYNC_VIDEO_MIMES else "photo",
                        "size": b["size"],
                        "_early_key": early_key,
                        "_early_from_me": is_from_me,
                        "_late_key": late_key,
                        "latest_ts": sent_ts if sent_ts is not None else 0.0,
                        "chat_jid": cjid,
                        "chat_jids": {cjid} if cjid else set(),
                        "stanza_id": stanza_id,
                        "caption": caption,
                        "filename": filename,
                        "duration_s": duration_s,
                    }
                    agg[sha] = entry
                else:
                    if cjid:
                        entry["chat_jids"].add(cjid)
                    if early_key < entry["_early_key"]:
                        entry["_early_key"] = early_key
                        entry["_early_from_me"] = is_from_me
                    if late_key > entry["_late_key"]:
                        entry["_late_key"] = late_key
                        entry["latest_ts"] = sent_ts if sent_ts is not None else 0.0
                        entry["chat_jid"] = cjid
                        entry["stanza_id"] = stanza_id
                        if caption:
                            entry["caption"] = caption
                        elif not entry["caption"]:
                            entry["caption"] = ""
                        if filename:
                            entry["filename"] = filename
                        if duration_s > 0:
                            entry["duration_s"] = duration_s
                    else:
                        if not entry["caption"] and caption:
                            entry["caption"] = caption
                        if not entry["filename"] and filename:
                            entry["filename"] = filename
                        if entry["duration_s"] <= 0 and duration_s > 0:
                            entry["duration_s"] = duration_s
        finally:
            conn.close()

    for entry in agg.values():
        entry["bucket"] = "out" if entry.pop("_early_from_me") == 1 else "in"
        entry.pop("_early_key", None)
        entry.pop("_late_key", None)
        cjid = entry["chat_jid"]
        entry["chat_name"] = chat_names.get(cjid) or cjid
        entry["chat_jids"] = sorted(entry["chat_jids"])
        entry["_all_chat_names"] = [chat_names.get(j, j) for j in entry["chat_jids"]]
    return agg


def get_ignored_chats(vault_dir: Path) -> dict[str, int]:
    """Return read-only {chat_jid: ignored_at} mapping from enrich.sqlite."""
    if not has_enrich_db(vault_dir):
        return {}
    conn = connect_enrich(vault_dir, readonly=True)
    try:
        if not _has_table(conn, "photos_ignored_chats"):
            return {}
        rows = conn.execute("SELECT chat_jid, ignored_at FROM photos_ignored_chats").fetchall()
        return {
            str(r["chat_jid"]): int(r["ignored_at"] or 0)
            for r in rows
            if r["chat_jid"]
        }
    finally:
        conn.close()


def set_ignored_chats(
    vault_dir: Path,
    chat_jids: Sequence[str],
    ignored: bool,
) -> dict[str, Any]:
    """Add or remove chat_jids from photos_ignored_chats in enrich.sqlite."""
    clean_jids = list(dict.fromkeys(str(j or "").strip() for j in chat_jids if str(j or "").strip()))
    _ensure_enrich_ready(vault_dir)
    flag = bool(ignored)
    now_ts = int(time.time())
    conn = connect_enrich(vault_dir, readonly=False)
    try:
        conn.execute("BEGIN IMMEDIATE")
        if clean_jids:
            if flag:
                conn.executemany(
                    "INSERT OR REPLACE INTO photos_ignored_chats (chat_jid, ignored_at) VALUES (?, ?)",
                    [(cj, now_ts) for cj in clean_jids],
                )
            else:
                for start in range(0, len(clean_jids), 500):
                    chunk = clean_jids[start : start + 500]
                    ph = ",".join("?" for _ in chunk)
                    conn.execute(
                        f"DELETE FROM photos_ignored_chats WHERE chat_jid IN ({ph})",
                        chunk,
                    )
        all_rows = conn.execute(
            "SELECT chat_jid FROM photos_ignored_chats ORDER BY chat_jid ASC"
        ).fetchall()
        conn.commit()
    finally:
        conn.close()
    return {
        "ok": True,
        "ignored": flag,
        "updated": len(clean_jids),
        "ignored_chat_jids": [str(r["chat_jid"]) for r in all_rows if r["chat_jid"]],
    }


def list_ignored_chats_summary(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
) -> dict[str, Any]:
    """Return ignored_chats with metadata and unignored noise_suggestions from chat_profiles."""
    ignored_map = get_ignored_chats(vault_dir)
    agg = _aggregate_vault_media_items(vault_dir, overlay_dir=overlay_dir)
    media_counts: dict[str, int] = {}
    for item in agg.values():
        for cj in item["chat_jids"]:
            media_counts[cj] = media_counts.get(cj, 0) + 1

    odir = resolve_overlay_dir(vault_dir, overlay_dir)
    chat_meta: dict[str, dict[str, str]] = {}
    for base_dir in (vault_dir, odir):
        if base_dir is None or not (base_dir / "vault.sqlite").is_file():
            continue
        vconn = connect_vault(base_dir, readonly=True)
        try:
            for r in vconn.execute("SELECT chat_jid, display_name, chat_type FROM chats").fetchall():
                cj = str(r["chat_jid"] or "").strip()
                if not cj:
                    continue
                entry = chat_meta.setdefault(cj, {"display_name": "", "chat_type": ""})
                dname = str(r["display_name"] or "").strip()
                ctype = str(r["chat_type"] or "").strip()
                if dname and not entry["display_name"]:
                    entry["display_name"] = dname
                if ctype and not entry["chat_type"]:
                    entry["chat_type"] = ctype
        finally:
            vconn.close()

    ignored_chats = [
        {
            "chat_jid": cj,
            "display_name": (chat_meta.get(cj) or {}).get("display_name") or cj,
            "chat_type": (chat_meta.get(cj) or {}).get("chat_type") or "",
            "media_count": media_counts.get(cj, 0),
            "ignored_at": ignored_at,
        }
        for cj, ignored_at in sorted(ignored_map.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    noise_by_jid: dict[str, dict[str, Any]] = {}
    if has_enrich_db(vault_dir):
        econn = connect_enrich(vault_dir, readonly=True)
        try:
            if _has_table(econn, "chat_profiles"):
                rows = econn.execute(
                    """
                    SELECT chat_jid, category, summary
                    FROM chat_profiles
                    WHERE relevance = 'noise'
                    ORDER BY created_at DESC
                    """
                ).fetchall()
                for r in rows:
                    cj = str(r["chat_jid"] or "").strip()
                    if not cj or cj in ignored_map or cj in noise_by_jid:
                        continue
                    mc = media_counts.get(cj, 0)
                    if mc <= 0:
                        continue
                    meta = chat_meta.get(cj) or {}
                    noise_by_jid[cj] = {
                        "chat_jid": cj,
                        "display_name": meta.get("display_name") or cj,
                        "chat_type": meta.get("chat_type") or "",
                        "media_count": mc,
                        "category": str(r["category"] or ""),
                        "summary": str(r["summary"] or ""),
                    }
        finally:
            econn.close()

    noise_suggestions = sorted(
        noise_by_jid.values(),
        key=lambda it: (-it["media_count"], it["display_name"].lower(), it["chat_jid"]),
    )
    return {
        "ignored_chats": ignored_chats,
        "noise_suggestions": noise_suggestions,
    }


def _extract_library_ids(libraries: Sequence[Mapping[str, Any]]) -> list[str]:
    lib_ids: list[str] = []
    seen: set[str] = set()
    for lib in libraries:
        lid = str(lib.get("id") or "").strip()
        if not lid:
            lib_path = str(lib.get("library_path") or "").strip()
            if lib_path:
                lid = photos_library_id(
                    str(lib.get("mode") or "local"),
                    str(lib.get("ssh_host") or ""),
                    lib_path,
                )
        if lid and lid not in seen:
            seen.add(lid)
            lib_ids.append(lid)
    return lib_ids


def get_visual_index_summary(
    vault_dir: Path,
    libraries: Sequence[Mapping[str, Any]] = (),
) -> dict[str, int]:
    """Return read-only DB-backed visual scan summary across configured libraries."""
    empty = {
        "assets_total": 0,
        "assets_checked": 0,
        "assets_hashed": 0,
        "visual_matched": 0,
        "vault_hashed": 0,
    }
    lib_ids = _extract_library_ids(libraries)
    if not lib_ids or not has_enrich_db(vault_dir):
        return empty

    conn = connect_enrich(vault_dir, readonly=True)
    try:
        if not _has_photos_sync_tables(conn):
            return empty
        has_checked_col = _has_column(conn, "photos_library_assets", "visual_checked_at")
        has_dhash_col = _has_column(conn, "photos_library_assets", "dhash_hex")
        checked_expr = (
            "COALESCE(SUM(CASE WHEN visual_checked_at IS NOT NULL THEN 1 ELSE 0 END), 0)"
            if has_checked_col
            else "0"
        )
        hashed_expr = (
            "COALESCE(SUM(CASE WHEN dhash_hex IS NOT NULL AND dhash_hex != '' THEN 1 ELSE 0 END), 0)"
            if has_dhash_col
            else "0"
        )
        ph = ",".join("?" for _ in lib_ids)
        asset_row = conn.execute(
            f"""
            SELECT COUNT(*) AS assets_total,
                   {checked_expr} AS assets_checked,
                   {hashed_expr} AS assets_hashed
            FROM photos_library_assets
            WHERE library_id IN ({ph})
              AND is_trashed = 0
              AND is_hidden = 0
            """,
            lib_ids,
        ).fetchone()
        assets_total = int(asset_row["assets_total"] or 0) if asset_row is not None else 0
        assets_checked = int(asset_row["assets_checked"] or 0) if asset_row is not None else 0
        assets_hashed = int(asset_row["assets_hashed"] or 0) if asset_row is not None else 0

        match_row = conn.execute(
            f"""
            SELECT COUNT(DISTINCT sha256) AS cnt
            FROM photos_asset_matches
            WHERE library_id IN ({ph})
              AND match_kind = 'visual'
            """,
            lib_ids,
        ).fetchone()
        visual_matched = int(match_row["cnt"] or 0) if match_row is not None else 0

        vault_hashed = 0
        if _has_table(conn, "media_visual_fingerprints"):
            v_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM media_visual_fingerprints
                WHERE dhash_hex IS NOT NULL AND dhash_hex != ''
                """
            ).fetchone()
            vault_hashed = int(v_row["cnt"] or 0) if v_row is not None else 0

        return {
            "assets_total": assets_total,
            "assets_checked": assets_checked,
            "assets_hashed": assets_hashed,
            "visual_matched": visual_matched,
            "vault_hashed": vault_hashed,
        }
    finally:
        conn.close()


def get_queued_triage_summary(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    libraries: Sequence[Mapping[str, Any]] = (),
) -> dict[str, int]:
    """Return {queued_count, queued_bytes, queued_likely} across currently queued triage items."""
    queued_shas = _load_queued_shas(vault_dir)
    if not queued_shas:
        return {"queued_count": 0, "queued_bytes": 0, "queued_likely": 0}
    blobs = _collect_vault_media_blobs(vault_dir, overlay_dir=overlay_dir)
    photos_status = get_media_photos_status_map(vault_dir, queued_shas, libraries)
    queued_count = 0
    queued_bytes = 0
    queued_likely = 0
    for sha in queued_shas:
        blob = blobs.get(sha)
        if blob is None:
            continue
        pstat = photos_status.get(sha, {})
        if pstat.get("photos_saved_libraries"):
            continue
        queued_count += 1
        queued_bytes += int(blob.get("size") or 0)
        if pstat.get("photos_visual_matches"):
            queued_likely += 1
    return {
        "queued_count": queued_count,
        "queued_bytes": queued_bytes,
        "queued_likely": queued_likely,
    }


def query_media_gallery(
    vault_dir: Path,
    *,
    libraries: Sequence[Mapping[str, Any]] = (),
    overlay_dir: Path | None = None,
    bucket: str = "in",
    status: str = "unsaved",
    library_id: str | None = None,
    media_type: str = "all",
    has_named_person: bool = False,
    has_priority_person: bool = False,
    person_uuid: str | None = None,
    chat_jid: str | None = None,
    q: str | None = None,
    from_ts: float | None = None,
    to_ts: float | None = None,
    quality: str = "all",
    sort: str = "priority",
    offset: int = 0,
    limit: int = 60,
    ids_only: bool = False,
) -> dict[str, Any]:
    """Query unified Vault Media Gallery with IN/OUT bucket, Apple Photos match, triage, quality, and priority filters."""
    eff_bucket = str(bucket or "in").strip().lower()
    if eff_bucket not in GALLERY_BUCKETS:
        raise ValueError(f"bucket must be one of {GALLERY_BUCKETS}; got {bucket!r}")
    eff_status = str(status or "unsaved").strip().lower()
    if eff_status not in GALLERY_STATUSES:
        raise ValueError(f"status must be one of {GALLERY_STATUSES}; got {status!r}")
    eff_media_type = str(media_type or "all").strip().lower()
    if eff_media_type not in GALLERY_MEDIA_TYPES:
        raise ValueError(f"media_type must be one of {GALLERY_MEDIA_TYPES}; got {media_type!r}")
    eff_quality = str(quality or "all").strip().lower()
    if eff_quality not in GALLERY_LIKELY_QUALITIES:
        raise ValueError(f"quality must be one of {GALLERY_LIKELY_QUALITIES}; got {quality!r}")
    eff_sort = str(sort or "priority").strip().lower()
    if eff_sort not in GALLERY_SORTS:
        raise ValueError(f"sort must be one of {GALLERY_SORTS}; got {sort!r}")

    eff_lib_id = (library_id or "").strip() or None
    eff_person_uuid = (person_uuid or "").strip() or None
    eff_chat_jid = (chat_jid or "").strip() or None
    eff_q = (q or "").strip().lower()
    eff_offset = max(0, int(offset))
    eff_limit = min(500, max(1, int(limit)))

    agg = _aggregate_vault_media_items(vault_dir, overlay_dir=overlay_dir)
    shas = sorted(agg.keys())
    photos_status = get_media_photos_status_map(vault_dir, shas, libraries)
    face_counts, named_people_map, all_matched_uuids = _load_face_annotations(vault_dir, shas)
    ignored_jids = set(get_ignored_chats(vault_dir).keys())
    priority_uuids = get_priority_person_uuids(vault_dir)

    chat_priority_people: dict[str, set[str]] = {}
    if priority_uuids:
        for sha, item in agg.items():
            prio_in_item = all_matched_uuids.get(sha, set()) & priority_uuids
            if not prio_in_item:
                continue
            for cj in item["chat_jids"]:
                if cj not in ignored_jids:
                    chat_priority_people.setdefault(cj, set()).update(prio_in_item)

    fp_dims: dict[str, tuple[int, int]] = {}
    if shas and has_enrich_db(vault_dir):
        econn = connect_enrich(vault_dir, readonly=True)
        try:
            if _has_table(econn, "media_visual_fingerprints"):
                for start in range(0, len(shas), 500):
                    chunk = shas[start : start + 500]
                    ph = ",".join("?" for _ in chunk)
                    for r in econn.execute(
                        f"SELECT sha256, width, height FROM media_visual_fingerprints WHERE sha256 IN ({ph})",
                        chunk,
                    ).fetchall():
                        fp_dims[str(r["sha256"])] = (int(r["width"] or 0), int(r["height"] or 0))
        finally:
            econn.close()

    # Enrich & apply non-bucket, non-status filters first so in_total / out_total are accurate.
    pre_bucket: list[dict[str, Any]] = []
    hidden_by_ignored_chats = 0
    for sha in shas:
        item = agg[sha]
        if eff_media_type != "all" and item["media_type"] != eff_media_type:
            item.pop("_all_chat_names", None)
            continue
        if eff_chat_jid and eff_chat_jid not in item["chat_jids"]:
            item.pop("_all_chat_names", None)
            continue
        if from_ts is not None and item["latest_ts"] < float(from_ts):
            item.pop("_all_chat_names", None)
            continue
        if to_ts is not None and item["latest_ts"] > float(to_ts):
            item.pop("_all_chat_names", None)
            continue

        npeople = named_people_map.get(sha, [])
        if has_named_person and not npeople:
            item.pop("_all_chat_names", None)
            continue
        item_priority_people_count = sum(
            1 for p in npeople if p["person_uuid"] in priority_uuids
        )
        if has_priority_person and item_priority_people_count <= 0:
            item.pop("_all_chat_names", None)
            continue
        if eff_person_uuid:
            matched_uuids = all_matched_uuids.get(sha, set())
            if eff_person_uuid not in matched_uuids and not any(
                p["person_uuid"] == eff_person_uuid for p in npeople
            ):
                item.pop("_all_chat_names", None)
                continue

        all_cnames = item.pop("_all_chat_names", [])
        if eff_q:
            haystack = " ".join(
                [
                    item["caption"],
                    item["filename"],
                    item["chat_name"],
                    *all_cnames,
                    *(p["display_name"] for p in npeople),
                ]
            ).lower()
            if eff_q not in haystack:
                continue

        if not eff_chat_jid and item["chat_jids"] and all(cj in ignored_jids for cj in item["chat_jids"]):
            if eff_bucket == "all" or item["bucket"] == eff_bucket:
                hidden_by_ignored_chats += 1
            continue

        pstat = photos_status.get(sha, {})
        saved_libs = list(pstat.get("photos_saved_libraries") or [])
        all_visual = list(pstat.get("photos_visual_matches") or [])
        scoped_visual = [
            dict(vm)
            for vm in all_visual
            if not eff_lib_id or vm["library_id"] == eff_lib_id
        ]
        triage = pstat.get("photos_triage")
        saved_ids = {lib["id"] for lib in saved_libs}
        is_saved = (eff_lib_id in saved_ids) if eff_lib_id else bool(saved_ids)
        has_visual = bool(scoped_visual) and not is_saved
        if is_saved:
            item_status = "saved"
        elif triage == "queued":
            item_status = "queued"
        elif triage == "ignored":
            item_status = "ignored"
        elif has_visual:
            item_status = "likely"
        else:
            item_status = "unsaved"

        vw, vh = fp_dims.get(sha, (0, 0))
        vsz = int(item["size"] or 0)
        for vm in scoped_visual:
            vm["quality"] = compare_visual_quality(
                vw,
                vh,
                vsz,
                int(vm.get("width") or 0),
                int(vm.get("height") or 0),
                int(vm.get("orig_size") or 0),
            )
        visual_quality = summarize_item_visual_quality(vw, vh, vsz, scoped_visual)

        active_chat_jids = [cj for cj in item["chat_jids"] if (eff_chat_jid or cj not in ignored_jids)]
        chat_priority_people_count = max(
            (len(chat_priority_people.get(cj, ())) for cj in active_chat_jids),
            default=0,
        )

        item["saved_libraries"] = saved_libs
        item["visual_matches"] = scoped_visual
        item["visual_quality"] = visual_quality
        item["width"] = vw
        item["height"] = vh
        item["triage"] = triage
        item["status"] = item_status
        item["face_count"] = face_counts.get(sha, 0)
        item["named_people"] = npeople
        item["named_people_count"] = len(npeople)
        item["chat_priority_people_count"] = chat_priority_people_count
        item["item_priority_people_count"] = item_priority_people_count
        pre_bucket.append(item)

    in_total = sum(1 for it in pre_bucket if it["bucket"] == "in")
    out_total = sum(1 for it in pre_bucket if it["bucket"] == "out")

    if eff_bucket == "all":
        bucket_items = pre_bucket
    else:
        bucket_items = [it for it in pre_bucket if it["bucket"] == eff_bucket]

    cnt_unsaved = 0
    cnt_likely = 0
    cnt_likely_vault_better = 0
    cnt_likely_same = 0
    cnt_likely_photos_better = 0
    cnt_queued = 0
    cnt_queued_likely = 0
    cnt_saved = 0
    cnt_ignored = 0
    queued_bytes = 0
    for it in bucket_items:
        st = it["status"]
        if st == "unsaved":
            cnt_unsaved += 1
        elif st == "likely":
            cnt_likely += 1
            vq = it.get("visual_quality")
            tier = vq["tier"] if vq else "same"
            if tier == "vault_better":
                cnt_likely_vault_better += 1
            elif tier == "photos_better":
                cnt_likely_photos_better += 1
            else:
                cnt_likely_same += 1
        elif st == "queued":
            cnt_queued += 1
            queued_bytes += int(it["size"] or 0)
            if it["visual_matches"]:
                cnt_queued_likely += 1
        elif st == "saved":
            cnt_saved += 1
        elif st == "ignored":
            cnt_ignored += 1

    counts = {
        "unsaved": cnt_unsaved,
        "likely": cnt_likely,
        "likely_vault_better": cnt_likely_vault_better,
        "likely_same": cnt_likely_same,
        "likely_photos_better": cnt_likely_photos_better,
        "queued": cnt_queued,
        "queued_likely": cnt_queued_likely,
        "saved": cnt_saved,
        "ignored": cnt_ignored,
        "total": len(bucket_items),
        "queued_bytes": queued_bytes,
        "in_total": in_total,
        "out_total": out_total,
        "ignored_chats_count": len(ignored_jids),
        "hidden_by_ignored_chats": hidden_by_ignored_chats,
        "priority_people_count": len(priority_uuids),
    }

    if eff_status == "all":
        filtered = list(bucket_items)
    else:
        filtered = [it for it in bucket_items if it["status"] == eff_status]

    if eff_quality != "all":
        filtered = [
            it
            for it in filtered
            if it["visual_quality"] is not None and it["visual_quality"]["tier"] == eff_quality
        ]

    def _base_sort_key(it: dict[str, Any]) -> tuple[Any, ...]:
        if eff_sort == "priority":
            return (
                -it["chat_priority_people_count"],
                -it["item_priority_people_count"],
                -it["latest_ts"],
                it["sha256"],
            )
        if eff_sort == "newest":
            return (-it["latest_ts"], it["sha256"])
        if eff_sort == "oldest":
            return (it["latest_ts"], it["sha256"])
        return (-it["size"], -it["latest_ts"], it["sha256"])

    if eff_status == "likely":
        filtered.sort(
            key=lambda it: (
                _QUALITY_SORT_RANK.get((it.get("visual_quality") or {}).get("tier", "same"), 1),
                *_base_sort_key(it),
            )
        )
    else:
        filtered.sort(key=_base_sort_key)

    total = len(filtered)
    if ids_only:
        return {
            "total": total,
            "shas": [it["sha256"] for it in filtered[:5000]],
        }

    page = filtered[eff_offset : eff_offset + eff_limit]
    return {
        "bucket": eff_bucket,
        "status": eff_status,
        "library_id": eff_lib_id,
        "quality": eff_quality,
        "sort": eff_sort,
        "total": total,
        "offset": eff_offset,
        "limit": eff_limit,
        "counts": counts,
        "items": page,
    }


def _default_save_job() -> dict[str, Any]:
    return {
        "running": False,
        "library_id": None,
        "library_label": None,
        "album": "",
        "total": 0,
        "done": 0,
        "saved": 0,
        "failed": 0,
        "failed_shas": [],
        "errors": [],
        "error_code": None,
        "error": None,
        "started_at": None,
        "finished_at": None,
    }


def _default_visual_job() -> dict[str, Any]:
    return {
        "running": False,
        "scope": "full",
        "pass_name": "idle",
        "library_id": None,
        "library_label": None,
        "vault_total": 0,
        "vault_done": 0,
        "assets_total": 0,
        "assets_done": 0,
        "matched": 0,
        "error_code": None,
        "error": None,
        "started_at": None,
        "finished_at": None,
    }


def build_export_filename(
    sha256: str,
    media_filename: str | None,
    mime: str | None,
    sent_ts: float | int | None,
    used_names: set[str],
) -> str:
    """Build a sanitized, collision-free export filename with mime extension enforcement."""
    sha_norm = str(sha256 or "").strip().lower()
    default_ext = _MIME_TO_EXT.get(str(mime or "").strip().lower(), "")

    raw = str(media_filename or "").replace("\\", "/").strip()
    base = raw.rsplit("/", 1)[-1] if raw else ""
    cleaned = "".join(
        ch for ch in base if ord(ch) >= 32 and ord(ch) != 127 and ch not in ("/", "\\", ":", "\x00")
    )
    cleaned = cleaned.lstrip(". ").rstrip(" ")
    if cleaned in ("", ".", ".."):
        cleaned = ""

    stem = ""
    ext = ""
    if cleaned:
        stem_part, ext_part = os.path.splitext(cleaned)
        stem_part = stem_part.lstrip(". ").rstrip(" ")
        if stem_part and stem_part not in (".", ".."):
            stem = stem_part
            ext = ext_part if len(ext_part) > 1 and ext_part.startswith(".") else ""
            if not ext and default_ext:
                ext = default_ext

    if not stem:
        ts_val = float(sent_ts) if sent_ts is not None else 0.0
        stamp = (
            time.strftime("%Y%m%d-%H%M%S", time.localtime(ts_val))
            if ts_val > 0
            else "19700101-000000"
        )
        short_sha = sha_norm[:8] or "media"
        stem = f"WA-{stamp}-{short_sha}"
        ext = default_ext

    stem = stem[:180]
    lower_used = {u.lower() for u in used_names}
    candidate = f"{stem}{ext}"
    idx = 2
    while candidate in used_names or candidate.lower() in lower_used:
        candidate = f"{stem}-{idx}{ext}"
        idx += 1
    used_names.add(candidate)
    return candidate


def _load_queued_shas(vault_dir: Path) -> list[str]:
    if not has_enrich_db(vault_dir):
        return []
    conn = connect_enrich(vault_dir, readonly=True)
    try:
        if not _has_photos_sync_tables(conn):
            return []
        rows = conn.execute(
            "SELECT sha256 FROM photos_media_triage WHERE state = 'queued' ORDER BY updated_at ASC, sha256 ASC"
        ).fetchall()
        return [str(r["sha256"]).strip().lower() for r in rows if r["sha256"]]
    finally:
        conn.close()


def _resolve_media_export_items(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    shas: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    target_shas: list[str] = []
    seen: set[str] = set()
    if shas is not None:
        for raw in shas:
            s = str(raw or "").strip().lower()
            if not s:
                continue
            if not _SHA256_RE.match(s):
                raise ValueError(f"Invalid SHA-256 hash: {raw!r}")
            if s not in seen:
                seen.add(s)
                target_shas.append(s)
    else:
        for s in _load_queued_shas(vault_dir):
            if s and s not in seen:
                seen.add(s)
                target_shas.append(s)

    if not target_shas:
        return []

    blobs = _collect_vault_media_blobs(vault_dir, overlay_dir=overlay_dir)
    agg = _aggregate_vault_media_items(vault_dir, overlay_dir=overlay_dir)
    items: list[dict[str, Any]] = []
    for sha in target_shas:
        blob = blobs.get(sha)
        meta = agg.get(sha)
        items.append(
            {
                "sha256": sha,
                "path": blob["path"] if blob else None,
                "mime": (blob["mime"] if blob else (meta["mime"] if meta else "")),
                "size": int(blob["size"]) if blob else 0,
                "filename": (meta.get("filename") or "") if meta else "",
                "sent_ts": float(meta.get("latest_ts") or 0.0) if meta else 0.0,
            }
        )
    return items


def _validate_export_dest_dir(
    vault_dir: Path,
    overlay_dir: Path | None,
    dest_dir: str | None,
) -> Path:
    if dest_dir is None or not str(dest_dir).strip():
        return (
            Path.home() / "Downloads" / f"WhatsApp Vault Export {time.strftime('%Y-%m-%d_%H%M%S')}"
        ).resolve()
    raw = str(dest_dir)
    if "\x00" in raw:
        raise ValueError("Destination path must not contain null bytes.")
    resolved = Path(raw).expanduser().resolve()
    v_res = Path(vault_dir).resolve()
    if resolved == v_res or v_res in resolved.parents:
        raise ValueError("Destination directory cannot be inside the Vault directory.")
    odir = resolve_overlay_dir(vault_dir, overlay_dir)
    if odir is not None:
        o_res = odir.resolve()
        if resolved == o_res or o_res in resolved.parents:
            raise ValueError("Destination directory cannot be inside the Vault overlay directory.")
    return resolved


def export_media_to_folder(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    shas: Sequence[str] | None = None,
    dest_dir: str | None = None,
) -> dict[str, Any]:
    """Copy selected or queued Vault media read-only into a user folder with original timestamps."""
    target_dir = _validate_export_dest_dir(vault_dir, overlay_dir, dest_dir)
    items = _resolve_media_export_items(vault_dir, overlay_dir=overlay_dir, shas=shas)
    if not items:
        raise ValueError("No media items to export.")

    target_dir.mkdir(parents=True, exist_ok=True)
    used_names: set[str] = {p.name for p in target_dir.iterdir()}

    exported = 0
    failed = 0
    errors: list[dict[str, str]] = []
    for item in items:
        sha = item["sha256"]
        src_raw = item["path"]
        src_path = Path(src_raw) if src_raw else None
        if src_path is None or not src_path.is_file():
            failed += 1
            errors.append({"sha256": sha, "error": "Media file missing from Vault."})
            continue
        out_name = build_export_filename(
            sha,
            item["filename"],
            item["mime"],
            item["sent_ts"],
            used_names,
        )
        dest_path = target_dir / out_name
        try:
            shutil.copyfile(src_path, dest_path)
            sent_ts = float(item["sent_ts"] or 0.0)
            if sent_ts > 0:
                os.utime(dest_path, (sent_ts, sent_ts))
            exported += 1
        except OSError as exc:
            failed += 1
            errors.append({"sha256": sha, "error": str(exc)})

    return {
        "ok": True,
        "exported": exported,
        "failed": failed,
        "dest_dir": str(target_dir),
        "errors": errors,
    }


class PhotosLibrarySyncManager:
    """Thread-safe manager for indexing configured Apple Photos libraries and local rematching."""

    LOCAL_POLL_INTERVAL_S = 60
    THUMB_BATCH_SIZE = 200

    def __init__(
        self,
        vault_dir: Path,
        *,
        settings: Any | None = None,
        overlay_dir: Path | None = None,
        runner: Callable[..., tuple[int, str, str]] | None = None,
        import_runner: Callable[..., tuple[int, str, str]] | None = None,
        scheduler_enabled: bool = False,
    ) -> None:
        self.vault_dir = Path(vault_dir)
        self.settings = settings
        self.overlay_dir = overlay_dir
        self._runner = runner
        self._import_runner = import_runner
        self._scheduler_enabled = bool(scheduler_enabled)

        self._lock = threading.RLock()
        self._cancel_event = threading.Event()
        self._save_cancel_event = threading.Event()
        self._visual_cancel_event = threading.Event()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._running: bool = False
        self._stage: str = "idle"
        self._error: str | None = None
        self._lib_states: dict[str, dict[str, Any]] = {}
        self._save_job: dict[str, Any] = _default_save_job()
        self._visual_job: dict[str, Any] = _default_visual_job()
        self._worker: threading.Thread | None = None
        self._save_worker: threading.Thread | None = None
        self._visual_worker: threading.Thread | None = None
        self._scheduler: threading.Thread | None = None

        if self._scheduler_enabled:
            self._scheduler = threading.Thread(
                target=self._scheduler_loop,
                name="wa-vault-photos-sched",
                daemon=True,
            )
            self._scheduler.start()

    def _effective_libraries(self, settings: Any | None = None) -> list[dict[str, str]]:
        s = settings if settings is not None else self.settings
        if s is None:
            return []
        if hasattr(s, "effective_photos_libraries"):
            return list(s.effective_photos_libraries())
        return []

    def test_library(self, mode: str, ssh_host: str, library_path: str) -> dict[str, Any]:
        return test_library(mode, ssh_host, library_path, runner=self._runner)

    def start_sync(
        self,
        settings: Any | None = None,
        *,
        library_id: str | None = None,
        force: bool = False,
    ) -> tuple[bool, str]:
        libs = self._effective_libraries(settings)
        if not libs:
            return False, "no_libraries"
        if library_id:
            targets = [lib for lib in libs if lib["id"] == library_id]
            if not targets:
                return False, "unknown_library"
        else:
            targets = libs
        all_ids = [lib["id"] for lib in libs]

        with self._lock:
            if self._running:
                return False, "already_running"
            self._cancel_event.clear()
            self._running = True
            self._stage = "syncing"
            self._error = None
            worker = threading.Thread(
                target=self._run_sync_worker,
                args=(targets, all_ids, bool(force)),
                name="wa-vault-photos-sync",
                daemon=True,
            )
            self._worker = worker
            worker.start()
        return True, "started"

    def _sync_targets_sync(
        self,
        targets: list[dict[str, str]],
        all_ids: list[str],
        force: bool,
    ) -> None:
        any_error: str | None = None
        for lib in targets:
            if self._cancel_event.is_set() or self._stop_event.is_set():
                break
            lid = lib["id"]
            with self._lock:
                prev = self._lib_states.get(lid, {})
                last_stat = prev.get("last_stat")
                st = dict(prev)
                st.update(
                    {
                        "id": lid,
                        "label": lib["label"],
                        "mode": lib["mode"],
                        "ssh_host": lib["ssh_host"],
                        "library_path": lib["library_path"],
                        "state": "syncing",
                    }
                )
                self._lib_states[lid] = st

            res = sync_library(
                self.vault_dir,
                lib,
                all_library_ids=all_ids,
                last_stat=last_stat,
                force=force,
                overlay_dir=self.overlay_dir,
                runner=self._runner,
                should_stop=lambda: self._cancel_event.is_set() or self._stop_event.is_set(),
            )
            now_ts = int(time.time())
            with self._lock:
                cur = dict(self._lib_states.get(lid, {}))
                cur["last_check_ts"] = now_ts
                if res.get("ok"):
                    cur["state"] = "done"
                    cur["last_stat"] = res.get("stat")
                    cur["last_sync_ts"] = res.get("synced_at", now_ts)
                    cur["asset_count"] = int(res.get("assets_total") or 0)
                    cur["matched_count"] = int(res.get("matched") or 0)
                    cur["error_code"] = None
                    cur["error_hint"] = ""
                elif res.get("cancelled"):
                    cur["state"] = "idle"
                elif res.get("offline"):
                    cur["state"] = "offline"
                    cur["error_code"] = res.get("error_code")
                    cur["error_hint"] = res.get("error_hint") or ""
                else:
                    cur["state"] = "error"
                    cur["error_code"] = res.get("error_code")
                    cur["error_hint"] = res.get("error_hint") or ""
                    any_error = cur["error_hint"] or cur["error_code"] or "Sync error"
                self._lib_states[lid] = cur

        with self._lock:
            if self._cancel_event.is_set():
                self._stage = "cancelled"
            elif any_error:
                self._stage = "error"
                self._error = any_error
            else:
                self._stage = "done"

    def _run_sync_worker(
        self,
        targets: list[dict[str, str]],
        all_ids: list[str],
        force: bool,
    ) -> None:
        try:
            self._sync_targets_sync(targets, all_ids, force)
        except Exception as exc:
            with self._lock:
                self._stage = "error"
                self._error = str(exc)
        finally:
            with self._lock:
                self._running = False

    def _scheduler_loop(self) -> None:
        # Initial startup check after a short grace delay.
        if self._stop_event.wait(timeout=1.5):
            return
        while not self._stop_event.is_set():
            s = self.settings
            enabled = bool(getattr(s, "photos_sync_enabled", True)) if s is not None else True
            interval_s = int(getattr(s, "photos_sync_interval_s", 900)) if s is not None else 900
            libs = self._effective_libraries(s)
            if enabled and libs and self.vault_dir.exists():
                now = time.time()
                due: list[dict[str, str]] = []
                with self._lock:
                    busy = self._running
                    for lib in libs:
                        st = self._lib_states.get(lib["id"], {})
                        last_chk = float(st.get("last_check_ts") or 0.0)
                        wait_s = self.LOCAL_POLL_INTERVAL_S if lib["mode"] == "local" else interval_s
                        if last_chk <= 0.0 or (now - last_chk) >= wait_s:
                            due.append(lib)
                if due and not busy:
                    with self._lock:
                        if not self._running:
                            self._cancel_event.clear()
                            self._running = True
                            self._stage = "syncing"
                            run_due = True
                        else:
                            run_due = False
                    if run_due:
                        try:
                            self._sync_targets_sync(due, [lib["id"] for lib in libs], False)
                        except Exception as exc:
                            with self._lock:
                                self._stage = "error"
                                self._error = str(exc)
                        finally:
                            with self._lock:
                                self._running = False
            self._wake_event.wait(timeout=float(self.LOCAL_POLL_INTERVAL_S))
            self._wake_event.clear()

    def notify_vault_changed(self, reason: str = "vault_changed", settings: Any | None = None) -> dict[str, int]:
        """Refresh local exact matches immediately when Vault changes and wake background sync."""
        libs = self._effective_libraries(settings)
        lib_ids = [lib["id"] for lib in libs]
        res = rematch_local(
            self.vault_dir,
            library_ids=lib_ids,
            overlay_dir=self.overlay_dir,
        )
        self._wake_event.set()
        return res

    def _snapshot_save_job_locked(self) -> dict[str, Any]:
        snap = dict(self._save_job)
        snap["failed_shas"] = list(self._save_job["failed_shas"])
        snap["errors"] = [dict(e) for e in self._save_job["errors"]]
        return snap

    def _snapshot_visual_job_locked(self) -> dict[str, Any]:
        return dict(self._visual_job)

    def start_bulk_save(
        self,
        library_id: str,
        *,
        album: str | None = None,
        shas: Sequence[str] | None = None,
        skip_likely: bool = False,
        batch_size: int = 25,
        settings: Any | None = None,
        import_runner: Callable[..., tuple[int, str, str]] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        eff_settings = settings if settings is not None else self.settings
        libs = self._effective_libraries(eff_settings)
        lib_id_clean = str(library_id or "").strip()
        target_lib = next((lib for lib in libs if lib["id"] == lib_id_clean), None)
        if target_lib is None:
            return 400, {
                "ok": False,
                "error_code": "unknown_library",
                "error": f"Unknown Photos library: {library_id!r}",
            }

        with self._lock:
            if self._save_job["running"]:
                return 409, {
                    "ok": False,
                    "error_code": "save_in_progress",
                    "error": "A Photos save job is already running.",
                }

        if album is not None:
            try:
                album_name = _validate_photos_import_album(album)
            except ValueError as exc:
                return 400, {
                    "ok": False,
                    "error_code": "invalid_album",
                    "error": str(exc),
                }
        else:
            raw_album = (
                getattr(eff_settings, "photos_import_album", "WhatsApp Vault")
                if eff_settings is not None
                else "WhatsApp Vault"
            )
            album_name = str(raw_album or "")

        try:
            items = _resolve_media_export_items(
                self.vault_dir,
                overlay_dir=self.overlay_dir,
                shas=shas,
            )
        except ValueError as exc:
            return 400, {
                "ok": False,
                "error_code": "invalid_shas",
                "error": str(exc),
            }

        skipped_all_likely = False
        if skip_likely and items and has_enrich_db(self.vault_dir):
            cand_shas = [it["sha256"] for it in items]
            econn = connect_enrich(self.vault_dir, readonly=True)
            try:
                if _has_photos_sync_tables(econn):
                    exact_set: set[str] = set()
                    visual_set: set[str] = set()
                    for start in range(0, len(cand_shas), 400):
                        chunk = cand_shas[start : start + 400]
                        ph = ",".join("?" for _ in chunk)
                        rows = econn.execute(
                            f"""
                            SELECT m.sha256, m.match_kind
                            FROM photos_asset_matches m
                            JOIN photos_library_assets a
                              ON a.library_id = m.library_id AND a.asset_uuid = m.asset_uuid
                            WHERE m.library_id = ?
                              AND m.sha256 IN ({ph})
                              AND a.is_trashed = 0
                              AND a.is_hidden = 0
                            """,
                            (target_lib["id"], *chunk),
                        ).fetchall()
                        for r in rows:
                            s = str(r["sha256"])
                            if r["match_kind"] == "exact":
                                exact_set.add(s)
                            elif r["match_kind"] == "visual":
                                visual_set.add(s)
                    skip_shas = visual_set - exact_set
                    if skip_shas:
                        items = [it for it in items if it["sha256"] not in skip_shas]
                        if not items:
                            skipped_all_likely = True
            finally:
                econn.close()

        if not items:
            err_msg = (
                "All queued items were skipped because they look similar to existing Photos originals."
                if skipped_all_likely
                else "No media marked to save."
            )
            return 400, {
                "ok": False,
                "error_code": "empty_queue",
                "error": err_msg,
            }

        active_state = check_active_photos_library(
            target_lib["mode"],
            target_lib["ssh_host"],
            target_lib["library_path"],
            runner=self._runner,
        )
        if active_state == "not_running":
            return 409, {
                "ok": False,
                "error_code": "photos_not_running",
                "error": (
                    "Photos.app is not running with the target library. "
                    "Open the target library in Photos.app, or use Export to Folder."
                ),
            }
        if active_state == "different_library":
            return 409, {
                "ok": False,
                "error_code": "different_library_open",
                "error": (
                    "Photos.app currently has a different library open. "
                    "Switch Photos.app to the target library first, or use Export to Folder."
                ),
            }

        eff_import_runner = import_runner or self._import_runner or self._runner
        eff_batch = max(1, int(batch_size))
        with self._lock:
            if self._save_job["running"]:
                return 409, {
                    "ok": False,
                    "error_code": "save_in_progress",
                    "error": "A Photos save job is already running.",
                }
            self._save_cancel_event.clear()
            self._save_job = {
                "running": True,
                "library_id": target_lib["id"],
                "library_label": target_lib["label"],
                "album": album_name,
                "total": len(items),
                "done": 0,
                "saved": 0,
                "failed": 0,
                "failed_shas": [],
                "errors": [],
                "error_code": None,
                "error": None,
                "started_at": int(time.time()),
                "finished_at": None,
            }
            worker = threading.Thread(
                target=self._run_bulk_save_worker,
                args=(target_lib, album_name, items, eff_batch, eff_settings, eff_import_runner),
                name="wa-vault-photos-save",
                daemon=True,
            )
            self._save_worker = worker
            worker.start()

        return 202, {"ok": True, "started": True, **self.status(eff_settings)}

    def _record_save_batch_failures(
        self,
        batch_items: Sequence[dict[str, Any]],
        error_msg: str,
        *,
        error_code: str | None = None,
    ) -> None:
        with self._lock:
            for item in batch_items:
                sha = item["sha256"]
                self._save_job["done"] += 1
                self._save_job["failed"] += 1
                self._save_job["failed_shas"].append(sha)
                self._save_job["errors"].append({"sha256": sha, "error": error_msg})
            if error_code:
                self._save_job["error_code"] = error_code
                self._save_job["error"] = error_msg

    def _record_save_batch_success(
        self,
        library_id: str,
        batch_items: Sequence[dict[str, Any]],
        imported_ids: Sequence[str],
    ) -> None:
        now_ts = int(time.time())
        _ensure_enrich_ready(self.vault_dir)
        conn = connect_enrich(self.vault_dir, readonly=False)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("BEGIN IMMEDIATE")
            for item, raw_id in zip(batch_items, imported_ids):
                sha = item["sha256"]
                asset_uuid = str(raw_id or "").split("/", 1)[0].strip()
                if asset_uuid:
                    kind = 1 if str(item.get("mime") or "") in PHOTOS_SYNC_VIDEO_MIMES else 0
                    orig_size = int(item.get("size") or 0)
                    conn.execute(
                        """
                        INSERT INTO photos_library_assets (
                            library_id, asset_uuid, media_kind, orig_size, width, height,
                            duration_s, created_ts, mod_ts, rel_orig_path, sha256,
                            is_trashed, is_hidden, synced_at
                        )
                        VALUES (?, ?, ?, ?, 0, 0, 0, NULL, NULL, '', ?, 0, 0, ?)
                        ON CONFLICT(library_id, asset_uuid) DO UPDATE SET
                            sha256 = excluded.sha256,
                            is_trashed = 0,
                            is_hidden = 0,
                            synced_at = excluded.synced_at
                        """,
                        (library_id, asset_uuid, kind, orig_size, sha, now_ts),
                    )
                    conn.execute(
                        """
                        INSERT INTO photos_asset_matches (
                            sha256, library_id, asset_uuid, match_kind, distance, checked_at
                        )
                        VALUES (?, ?, ?, 'exact', 0.0, ?)
                        ON CONFLICT(sha256, library_id, asset_uuid) DO UPDATE SET
                            match_kind = 'exact',
                            distance = 0.0,
                            checked_at = excluded.checked_at
                        """,
                        (sha, library_id, asset_uuid, now_ts),
                    )
                conn.execute(
                    "DELETE FROM photos_media_triage WHERE sha256 = ? AND state = 'queued'",
                    (sha,),
                )
            conn.commit()
        finally:
            conn.close()

        with self._lock:
            n = len(batch_items)
            self._save_job["done"] += n
            self._save_job["saved"] += n

    def _run_save_batch_local(
        self,
        lib: Mapping[str, str],
        album_name: str,
        staged_items: Sequence[tuple[dict[str, Any], str]],
        import_runner: Callable[..., tuple[int, str, str]] | None,
        should_stop: Callable[[], bool],
    ) -> tuple[int, str, str]:
        tmp_dir = Path(tempfile.mkdtemp(prefix="wa_photos_save_"))
        os.chmod(tmp_dir, 0o700)
        try:
            staged_paths: list[str] = []
            for item, staged_name in staged_items:
                dst = tmp_dir / staged_name
                shutil.copyfile(item["path"], dst)
                sent_ts = float(item["sent_ts"] or 0.0)
                if sent_ts > 0:
                    os.utime(dst, (sent_ts, sent_ts))
                staged_paths.append(str(dst))
            cmd = _build_photos_script_cmd(
                _photos_add_only_script_path(),
                ("import", lib["library_path"], album_name, *staged_paths),
                "local",
                "",
            )
            return _invoke_runner(import_runner, cmd, should_stop=should_stop)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _run_save_batch_ssh(
        self,
        lib: Mapping[str, str],
        album_name: str,
        staged_items: Sequence[tuple[dict[str, Any], str]],
        import_runner: Callable[..., tuple[int, str, str]] | None,
        should_stop: Callable[[], bool],
    ) -> tuple[int, str, str]:
        ssh_host = lib["ssh_host"]
        mk_cmd = _build_ssh_cmd(
            ssh_host,
            'd=$(mktemp -d /tmp/wa_photos_save.XXXXXX) && chmod 700 "$d" && printf \'%s\\n\' "$d"',
        )
        rc, stdout, stderr = _invoke_runner(import_runner, mk_cmd, should_stop=should_stop)
        if rc != 0:
            return rc, stdout, stderr or "Failed to create remote staging directory."
        rtmp_lines = [ln.strip() for ln in (stdout or "").splitlines() if ln.strip()]
        if not rtmp_lines:
            return 1, "", "Remote staging directory command returned empty path."
        rtmp = rtmp_lines[0]

        try:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                for item, staged_name in staged_items:
                    src_path = Path(item["path"])
                    ti = tf.gettarinfo(str(src_path), arcname=staged_name)
                    sent_ts = float(item["sent_ts"] or 0.0)
                    if sent_ts > 0:
                        ti.mtime = int(sent_ts)
                    ti.mode = 0o600
                    with src_path.open("rb") as fh:
                        tf.addfile(ti, fh)
            tar_bytes = buf.getvalue()

            tar_cmd = _build_ssh_cmd(ssh_host, f"tar -xf - -C {shlex.quote(rtmp)}")
            rc_tar, out_tar, err_tar = _invoke_runner(
                import_runner,
                tar_cmd,
                stdin_bytes=tar_bytes,
                should_stop=should_stop,
            )
            if rc_tar != 0:
                return rc_tar, out_tar, err_tar or "Failed to stream media batch over SSH."

            remote_files = [f"{rtmp.rstrip('/')}/{name}" for _, name in staged_items]
            imp_cmd = _build_photos_script_cmd(
                _photos_add_only_script_path(),
                ("import", lib["library_path"], album_name, *remote_files),
                "ssh",
                ssh_host,
            )
            return _invoke_runner(import_runner, imp_cmd, should_stop=should_stop)
        finally:
            rm_cmd = _build_ssh_cmd(ssh_host, f"rm -rf -- {shlex.quote(rtmp)}")
            try:
                _invoke_runner(import_runner, rm_cmd)
            except Exception:
                pass

    def _run_bulk_save_worker(
        self,
        lib: dict[str, str],
        album_name: str,
        items: list[dict[str, Any]],
        batch_size: int,
        eff_settings: Any | None,
        import_runner: Callable[..., tuple[int, str, str]] | None,
    ) -> None:
        used_names: set[str] = set()
        should_stop = lambda: self._save_cancel_event.is_set() or self._stop_event.is_set()
        saved_any = False

        try:
            for start in range(0, len(items), batch_size):
                if should_stop():
                    break
                chunk = items[start : start + batch_size]
                valid_items: list[dict[str, Any]] = []
                missing_items: list[dict[str, Any]] = []
                for item in chunk:
                    p = item["path"]
                    if p and Path(p).is_file():
                        valid_items.append(item)
                    else:
                        missing_items.append(item)

                if missing_items:
                    self._record_save_batch_failures(missing_items, "Media file missing from Vault.")
                if not valid_items or should_stop():
                    continue

                staged_items = [
                    (
                        item,
                        build_export_filename(
                            item["sha256"],
                            item["filename"],
                            item["mime"],
                            item["sent_ts"],
                            used_names,
                        ),
                    )
                    for item in valid_items
                ]

                try:
                    if lib["mode"] == "local":
                        rc, stdout, stderr = self._run_save_batch_local(
                            lib, album_name, staged_items, import_runner, should_stop
                        )
                    elif lib["mode"] == "ssh":
                        rc, stdout, stderr = self._run_save_batch_ssh(
                            lib, album_name, staged_items, import_runner, should_stop
                        )
                    else:
                        rc, stdout, stderr = 1, "", f"Unsupported mode: {lib['mode']}"
                except Exception as exc:
                    self._record_save_batch_failures(valid_items, str(exc))
                    continue

                if should_stop():
                    break

                imported_ids: list[str] = []
                for line in (stdout or "").splitlines():
                    if line.startswith("IMPORTED\t"):
                        raw_id = line.split("\t", 1)[1].strip()
                        if raw_id:
                            imported_ids.append(raw_id)

                if rc == 42:
                    self._record_save_batch_failures(
                        valid_items,
                        "Photos.app is not running with the target library.",
                        error_code="photos_not_running",
                    )
                    break
                if rc == 43:
                    self._record_save_batch_failures(
                        valid_items,
                        "Photos.app currently has a different library open.",
                        error_code="different_library_open",
                    )
                    break
                if rc != 0 or len(imported_ids) != len(valid_items):
                    err_msg = (stderr or "").strip() or (
                        f"Photos import failed (rc={rc}, imported={len(imported_ids)}/{len(valid_items)})."
                    )
                    self._record_save_batch_failures(valid_items, err_msg)
                    continue

                self._record_save_batch_success(lib["id"], valid_items, imported_ids)
                saved_any = True
        except Exception as exc:
            with self._lock:
                self._save_job["error_code"] = self._save_job["error_code"] or "save_error"
                self._save_job["error"] = str(exc)
        finally:
            cancelled = self._save_cancel_event.is_set() or self._stop_event.is_set()
            with self._lock:
                if cancelled and self._save_job["error_code"] is None:
                    self._save_job["error_code"] = "cancelled"
                    self._save_job["error"] = "Save job cancelled."
                self._save_job["running"] = False
                self._save_job["finished_at"] = int(time.time())

        if saved_any and not cancelled:
            self.start_sync(eff_settings, library_id=lib["id"], force=True)

    def cancel_bulk_save(self) -> bool:
        with self._lock:
            was_running = bool(self._save_job.get("running"))
            self._save_cancel_event.set()
            return was_running

    def start_visual_scan(
        self,
        library_id: str | None = None,
        scope: str = "full",
        *,
        settings: Any | None = None,
    ) -> tuple[int, dict[str, Any]]:
        eff_settings = settings if settings is not None else self.settings
        eff_scope = str(scope or "full").strip().lower()
        if eff_scope not in ("people", "full"):
            return 400, {
                "ok": False,
                "error_code": "invalid_scope",
                "error": f"scope must be 'people' or 'full'; got {scope!r}",
            }

        libs = self._effective_libraries(eff_settings)
        if not libs:
            return 400, {
                "ok": False,
                "error_code": "no_libraries",
                "error": "No Apple Photos libraries configured.",
            }

        lib_id_clean = (library_id or "").strip() or None
        if lib_id_clean:
            targets = [lib for lib in libs if lib["id"] == lib_id_clean]
            if not targets:
                return 400, {
                    "ok": False,
                    "error_code": "unknown_library",
                    "error": f"Unknown Photos library: {library_id!r}",
                }
        else:
            targets = libs

        target_ids = [lib["id"] for lib in targets]
        initial_matched = self._count_visual_matches_for_libs(target_ids)

        with self._lock:
            if self._visual_job["running"]:
                return 409, {
                    "ok": False,
                    "error_code": "visual_scan_in_progress",
                    "error": "A visual scan job is already running.",
                }
            self._visual_cancel_event.clear()
            self._visual_job = {
                "running": True,
                "scope": eff_scope,
                "pass_name": "people",
                "library_id": targets[0]["id"] if len(targets) == 1 else None,
                "library_label": targets[0]["label"] if len(targets) == 1 else None,
                "vault_total": 0,
                "vault_done": 0,
                "assets_total": 0,
                "assets_done": 0,
                "matched": initial_matched,
                "error_code": None,
                "error": None,
                "started_at": int(time.time()),
                "finished_at": None,
            }
            worker = threading.Thread(
                target=self._run_visual_scan_worker,
                args=(targets, eff_scope, eff_settings),
                name="wa-vault-photos-visual",
                daemon=True,
            )
            self._visual_worker = worker
            worker.start()

        return 202, {"ok": True, "started": True, **self.status(eff_settings)}

    def _count_visual_matches_for_libs(self, library_ids: Sequence[str]) -> int:
        ids = [str(lid).strip() for lid in library_ids if str(lid).strip()]
        if not ids or not has_enrich_db(self.vault_dir):
            return 0
        conn = connect_enrich(self.vault_dir, readonly=True)
        try:
            if not _has_photos_sync_tables(conn):
                return 0
            ph = ",".join("?" for _ in ids)
            row = conn.execute(
                f"""
                SELECT COUNT(DISTINCT sha256) AS cnt
                FROM photos_asset_matches
                WHERE library_id IN ({ph})
                  AND match_kind = 'visual'
                """,
                ids,
            ).fetchone()
            return int(row["cnt"] or 0) if row is not None else 0
        finally:
            conn.close()

    def _refresh_matches_if_lib_hashed(
        self,
        library_id: str,
        target_ids: Sequence[str],
        unmatched_shas: Sequence[str],
        blobs: Mapping[str, Mapping[str, Any]],
        durations_by_sha: Mapping[str, float],
    ) -> None:
        conn = connect_enrich(self.vault_dir, readonly=True)
        try:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM photos_library_assets
                WHERE library_id = ?
                  AND is_trashed = 0
                  AND is_hidden = 0
                  AND dhash_hex IS NOT NULL
                  AND dhash_hex != ''
                """,
                (library_id,),
            ).fetchone()
            assets_hashed = int(row["cnt"] or 0) if row is not None else 0
        finally:
            conn.close()
        if assets_hashed > 0:
            self._refresh_visual_matches_for_lib(
                library_id,
                unmatched_shas,
                blobs,
                durations_by_sha,
                int(time.time()),
            )
            matched = self._count_visual_matches_for_libs(target_ids)
            with self._lock:
                self._visual_job["matched"] = matched

    def cancel_visual_scan(self) -> bool:
        with self._lock:
            was_running = bool(self._visual_job.get("running"))
            self._visual_cancel_event.set()
            return was_running

    def _fingerprint_vault_blobs(
        self,
        target_shas: Sequence[str],
        blobs: Mapping[str, Mapping[str, Any]],
        durations_by_sha: Mapping[str, float],
        should_stop: Callable[[], bool],
    ) -> None:
        if not target_shas:
            with self._lock:
                self._visual_job["vault_total"] = 0
                self._visual_job["vault_done"] = 0
            return
        conn = connect_enrich(self.vault_dir, readonly=True)
        try:
            existing: set[str] = set()
            for start in range(0, len(target_shas), 500):
                chunk = list(target_shas[start : start + 500])
                ph = ",".join("?" for _ in chunk)
                for r in conn.execute(
                    f"SELECT sha256 FROM media_visual_fingerprints WHERE dhash_hex IS NOT NULL AND dhash_hex != '' AND sha256 IN ({ph})",
                    chunk,
                ).fetchall():
                    existing.add(str(r["sha256"]))
        finally:
            conn.close()

        pending = [sha for sha in target_shas if sha not in existing]
        with self._lock:
            self._visual_job["vault_total"] = len(target_shas)
            self._visual_job["vault_done"] = len(existing)

        now_ts = int(time.time())
        batch_rows: list[tuple[Any, ...]] = []
        for sha in pending:
            if should_stop():
                break
            blob = blobs.get(sha)
            if blob is not None:
                dur = float(durations_by_sha.get(sha) or 0.0)
                fp = fingerprint_local_media(Path(blob["path"]), blob["mime"], duration_s=dur)
                if fp is not None:
                    batch_rows.append(
                        (
                            sha,
                            int(fp["width"]),
                            int(fp["height"]),
                            fp["dhash_hex"],
                            sqlite3.Binary(fp["color_sig"]),
                            dur,
                            now_ts,
                        )
                    )
            with self._lock:
                self._visual_job["vault_done"] += 1
            if len(batch_rows) >= 20:
                self._store_vault_fingerprints(batch_rows)
                batch_rows.clear()
        if batch_rows:
            self._store_vault_fingerprints(batch_rows)

    def _store_vault_fingerprints(self, rows: Sequence[tuple[Any, ...]]) -> None:
        if not rows:
            return
        conn = connect_enrich(self.vault_dir, readonly=False)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.executemany(
                """
                INSERT INTO media_visual_fingerprints (
                    sha256, width, height, dhash_hex, color_sig, duration_s, fingerprinted_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    width = excluded.width,
                    height = excluded.height,
                    dhash_hex = excluded.dhash_hex,
                    color_sig = excluded.color_sig,
                    duration_s = excluded.duration_s,
                    fingerprinted_at = excluded.fingerprinted_at
                """,
                rows,
            )
            conn.commit()
        finally:
            conn.close()

    def _refresh_visual_matches_for_lib(
        self,
        library_id: str,
        unmatched_shas: Sequence[str],
        blobs: Mapping[str, Mapping[str, Any]],
        durations_by_sha: Mapping[str, float],
        now_ts: int,
    ) -> int:
        if not unmatched_shas:
            return 0
        conn = connect_enrich(self.vault_dir, readonly=False)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            vault_fps: list[dict[str, Any]] = []
            for start in range(0, len(unmatched_shas), 500):
                chunk = list(unmatched_shas[start : start + 500])
                ph = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT sha256, width, height, dhash_hex, color_sig, duration_s
                    FROM media_visual_fingerprints
                    WHERE dhash_hex IS NOT NULL AND sha256 IN ({ph})
                    """,
                    chunk,
                ).fetchall()
                for r in rows:
                    sha = str(r["sha256"])
                    blob = blobs.get(sha)
                    mime = str(blob["mime"]) if blob else ""
                    mkind = 1 if mime in PHOTOS_SYNC_VIDEO_MIMES else 0
                    vault_fps.append(
                        {
                            "sha256": sha,
                            "width": int(r["width"] or 0),
                            "height": int(r["height"] or 0),
                            "dhash_hex": str(r["dhash_hex"]),
                            "color_sig": bytes(r["color_sig"]) if r["color_sig"] is not None else b"",
                            "duration_s": float(r["duration_s"] or durations_by_sha.get(sha) or 0.0),
                            "media_kind": mkind,
                        }
                    )

            if not vault_fps:
                return 0

            asset_rows = conn.execute(
                """
                SELECT asset_uuid, media_kind, width, height, duration_s, dhash_hex, color_sig
                FROM photos_library_assets
                WHERE library_id = ?
                  AND is_trashed = 0
                  AND is_hidden = 0
                  AND dhash_hex IS NOT NULL
                """,
                (library_id,),
            ).fetchall()
            photo_assets = [
                {
                    "asset_uuid": str(r["asset_uuid"]),
                    "media_kind": int(r["media_kind"] or 0),
                    "width": int(r["width"] or 0),
                    "height": int(r["height"] or 0),
                    "duration_s": float(r["duration_s"] or 0.0),
                    "dhash_hex": str(r["dhash_hex"]),
                    "color_sig": bytes(r["color_sig"]) if r["color_sig"] is not None else b"",
                }
                for r in asset_rows
            ]
            if not photo_assets:
                return 0

            vault_people_map: dict[str, set[str]] = {}
            if _has_table(conn, "media_face_matches"):
                for start in range(0, len(unmatched_shas), 500):
                    chunk = list(unmatched_shas[start : start + 500])
                    ph = ",".join("?" for _ in chunk)
                    for r in conn.execute(
                        f"SELECT DISTINCT sha256, person_uuid FROM media_face_matches WHERE sha256 IN ({ph})",
                        chunk,
                    ).fetchall():
                        puuid = str(r["person_uuid"] or "").strip()
                        if puuid:
                            vault_people_map.setdefault(str(r["sha256"]), set()).add(puuid)

            photo_people_map: dict[str, set[str]] = {}
            if _has_table(conn, "photos_library_asset_people"):
                for r in conn.execute(
                    "SELECT asset_uuid, person_uuid FROM photos_library_asset_people WHERE library_id = ?",
                    (library_id,),
                ).fetchall():
                    photo_people_map.setdefault(str(r["asset_uuid"]), set()).add(str(r["person_uuid"]))

            matches = match_visual_candidates(
                vault_fps,
                photo_assets,
                vault_people_map=vault_people_map,
                photo_people_map=photo_people_map,
            )

            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "DELETE FROM photos_asset_matches WHERE library_id = ? AND match_kind = 'visual'",
                (library_id,),
            )
            if matches:
                conn.executemany(
                    """
                    INSERT INTO photos_asset_matches (
                        sha256, library_id, asset_uuid, match_kind, distance, checked_at
                    )
                    VALUES (?, ?, ?, 'visual', ?, ?)
                    ON CONFLICT(sha256, library_id, asset_uuid) DO NOTHING
                    """,
                    [(sha, library_id, auuid, dist, now_ts) for sha, auuid, dist in matches],
                )
            conn.commit()
            return len(matches)
        finally:
            conn.close()

    def _fetch_and_store_thumb_batches(
        self,
        lib: Mapping[str, str],
        assets: Sequence[tuple[str, str, int]],
        unmatched_shas: Sequence[str],
        blobs: Mapping[str, Mapping[str, Any]],
        durations_by_sha: Mapping[str, float],
        should_stop: Callable[[], bool],
        *,
        target_ids: Sequence[str] | None = None,
    ) -> tuple[bool, str | None, str | None]:
        """Stream thumbs in cancellable batches of THUMB_BATCH_SIZE, committing each batch immediately."""
        mode = lib["mode"]
        ssh_host = lib["ssh_host"]
        lib_path = lib["library_path"]
        lib_id = lib["id"]
        batch_sz = max(1, int(self.THUMB_BATCH_SIZE))
        thumbs_cmd = _build_photos_index_cmd("thumbs", mode, ssh_host, lib_path)

        for start in range(0, len(assets), batch_sz):
            if should_stop():
                return False, None, None
            chunk = assets[start : start + batch_sz]
            stdin_payload = "".join(f"{auuid}\t{rel}\t{kind}\n" for auuid, rel, kind in chunk)
            try:
                rc, stdout, stderr = _invoke_runner(
                    self._runner,
                    thumbs_cmd,
                    stdin_text=stdin_payload,
                    should_stop=should_stop,
                )
            except Exception as exc:
                code = "host_unreachable" if mode == "ssh" else "sqlite_error"
                return False, code, str(exc)

            if should_stop():
                return False, None, None

            if rc != 0:
                code, reachable, hint = _classify_extract_error(mode, ssh_host, lib_path, rc, stderr)
                if not reachable:
                    code = "host_unreachable"
                return False, code, hint

            now_ts = int(time.time())
            fp_updates: list[tuple[str, bytes, int, str, str]] = []
            miss_updates: list[tuple[int, str, str]] = []
            for line in (stdout or "").splitlines():
                parts = line.rstrip("\r\n").split("\t")
                if not parts:
                    continue
                tag = parts[0]
                if tag == "THUMB" and len(parts) >= 3:
                    auuid = parts[1].strip()
                    b64 = parts[2].strip()
                    if not auuid or not b64:
                        continue
                    try:
                        bmp_bytes = base64.b64decode(b64)
                        dhash_hex, color_sig = fingerprint_from_bmp(bmp_bytes)
                    except Exception:
                        miss_updates.append((now_ts, lib_id, auuid))
                        continue
                    fp_updates.append((dhash_hex, sqlite3.Binary(color_sig), now_ts, lib_id, auuid))
                elif tag == "MISS" and len(parts) >= 2:
                    auuid = parts[1].strip()
                    if auuid:
                        miss_updates.append((now_ts, lib_id, auuid))

            if fp_updates or miss_updates:
                conn = connect_enrich(self.vault_dir, readonly=False)
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    if fp_updates:
                        conn.executemany(
                            """
                            UPDATE photos_library_assets
                            SET dhash_hex = ?, color_sig = ?, visual_checked_at = ?
                            WHERE library_id = ? AND asset_uuid = ?
                            """,
                            fp_updates,
                        )
                    if miss_updates:
                        conn.executemany(
                            """
                            UPDATE photos_library_assets
                            SET visual_checked_at = ?
                            WHERE library_id = ? AND asset_uuid = ?
                            """,
                            miss_updates,
                        )
                    conn.commit()
                finally:
                    conn.close()

            matched = self._refresh_visual_matches_for_lib(
                lib_id,
                unmatched_shas,
                blobs,
                durations_by_sha,
                now_ts,
            )
            total_matched = (
                self._count_visual_matches_for_libs(target_ids)
                if target_ids and len(target_ids) > 1
                else matched
            )
            with self._lock:
                self._visual_job["assets_done"] += len(chunk)
                self._visual_job["matched"] = total_matched

        return True, None, None

    def _scan_library_visual(
        self,
        lib: Mapping[str, str],
        scope: str,
        blobs: Mapping[str, Mapping[str, Any]],
        durations_by_sha: Mapping[str, float],
        should_stop: Callable[[], bool],
        *,
        all_target_ids: Sequence[str] | None = None,
    ) -> tuple[bool, str | None, str | None]:
        mode = lib["mode"]
        ssh_host = lib["ssh_host"]
        lib_path = lib["library_path"]
        lib_id = lib["id"]
        target_ids = list(all_target_ids) if all_target_ids else [lib_id]

        try:
            _validate_photos_source_config(mode, ssh_host, lib_path)
        except ValueError as exc:
            return False, "invalid_config", str(exc)

        _ensure_enrich_ready(self.vault_dir)

        # Unmatched Vault blobs for this library (both IN and OUT).
        conn = connect_enrich(self.vault_dir, readonly=True)
        try:
            exact_rows = conn.execute(
                """
                SELECT DISTINCT m.sha256
                FROM photos_asset_matches m
                JOIN photos_library_assets a
                  ON a.library_id = m.library_id AND a.asset_uuid = m.asset_uuid
                WHERE m.library_id = ?
                  AND m.match_kind = 'exact'
                  AND a.is_trashed = 0
                  AND a.is_hidden = 0
                """,
                (lib_id,),
            ).fetchall()
            exact_shas = {str(r["sha256"]) for r in exact_rows}
        finally:
            conn.close()

        unmatched_shas = sorted(sha for sha in blobs if sha not in exact_shas)
        if not unmatched_shas:
            return True, None, None

        # Pass 1: People-seeded narrow candidate set.
        with self._lock:
            self._visual_job["pass_name"] = "people"
            self._visual_job["library_id"] = lib_id
            self._visual_job["library_label"] = lib["label"]

        people_cmd = _build_photos_index_cmd("people", mode, ssh_host, lib_path)
        try:
            rc, stdout, stderr = _invoke_runner(self._runner, people_cmd, should_stop=should_stop)
        except Exception as exc:
            code = "host_unreachable" if mode == "ssh" else "sqlite_error"
            return False, code, str(exc)

        if should_stop():
            return False, None, None

        if rc != 0:
            code, reachable, hint = _classify_extract_error(mode, ssh_host, lib_path, rc, stderr)
            if not reachable:
                code = "host_unreachable"
            return False, code, hint

        parsed_asset_people: list[tuple[str, str]] = []
        for line in (stdout or "").splitlines():
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) >= 3 and parts[0] == "ASSET_PERSON":
                auuid = parts[1].strip()
                puuid = parts[2].strip()
                if auuid and puuid:
                    parsed_asset_people.append((auuid, puuid))

        conn = connect_enrich(self.vault_dir, readonly=False)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("BEGIN IMMEDIATE")
            known_assets = {
                str(r[0])
                for r in conn.execute(
                    "SELECT asset_uuid FROM photos_library_assets WHERE library_id = ?",
                    (lib_id,),
                ).fetchall()
            }
            conn.execute(
                "DELETE FROM photos_library_asset_people WHERE library_id = ?",
                (lib_id,),
            )
            valid_pairs = [
                (lib_id, auuid, puuid)
                for auuid, puuid in parsed_asset_people
                if auuid in known_assets
            ]
            if valid_pairs:
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO photos_library_asset_people (library_id, asset_uuid, person_uuid)
                    VALUES (?, ?, ?)
                    """,
                    valid_pairs,
                )
            conn.commit()
        finally:
            conn.close()

        # Find unmatched Vault blobs that have face matches.
        vault_people: dict[str, set[str]] = {}
        conn = connect_enrich(self.vault_dir, readonly=True)
        try:
            if _has_table(conn, "media_face_matches"):
                for start in range(0, len(unmatched_shas), 500):
                    chunk = unmatched_shas[start : start + 500]
                    ph = ",".join("?" for _ in chunk)
                    for r in conn.execute(
                        f"SELECT DISTINCT sha256, person_uuid FROM media_face_matches WHERE sha256 IN ({ph})",
                        chunk,
                    ).fetchall():
                        puuid = str(r["person_uuid"] or "").strip()
                        if puuid:
                            vault_people.setdefault(str(r["sha256"]), set()).add(puuid)
        finally:
            conn.close()

        p1_shas = sorted(sha for sha in unmatched_shas if vault_people.get(sha))
        if p1_shas:
            self._fingerprint_vault_blobs(p1_shas, blobs, durations_by_sha, should_stop)
            if should_stop():
                self._refresh_matches_if_lib_hashed(
                    lib_id, target_ids, unmatched_shas, blobs, durations_by_sha
                )
                return False, None, None

            shared_people = sorted({puuid for sha in p1_shas for puuid in vault_people[sha]})
            p1_assets: list[tuple[str, str, int]] = []
            p1_total_all = 0
            if shared_people:
                conn = connect_enrich(self.vault_dir, readonly=True)
                try:
                    seen_p1: set[str] = set()
                    for start in range(0, len(shared_people), 400):
                        chunk = shared_people[start : start + 400]
                        ph = ",".join("?" for _ in chunk)
                        rows = conn.execute(
                            f"""
                            SELECT DISTINCT a.asset_uuid, a.rel_orig_path, a.media_kind, a.visual_checked_at
                            FROM photos_library_asset_people ap
                            JOIN photos_library_assets a
                              ON a.library_id = ap.library_id AND a.asset_uuid = ap.asset_uuid
                            WHERE ap.library_id = ?
                              AND ap.person_uuid IN ({ph})
                              AND a.is_trashed = 0
                              AND a.is_hidden = 0
                            ORDER BY a.asset_uuid
                            """,
                            (lib_id, *chunk),
                        ).fetchall()
                        for r in rows:
                            auuid = str(r["asset_uuid"])
                            if auuid not in seen_p1:
                                seen_p1.add(auuid)
                                if r["visual_checked_at"] is None:
                                    p1_assets.append(
                                        (auuid, str(r["rel_orig_path"] or ""), int(r["media_kind"] or 0))
                                    )
                    p1_assets.sort(key=lambda item: item[0])
                    p1_total_all = len(seen_p1)
                finally:
                    conn.close()

            p1_already_checked = max(0, p1_total_all - len(p1_assets))
            with self._lock:
                self._visual_job["assets_total"] = p1_total_all
                self._visual_job["assets_done"] = p1_already_checked

            if p1_assets:
                ok, err_code, err_hint = self._fetch_and_store_thumb_batches(
                    lib,
                    p1_assets,
                    unmatched_shas,
                    blobs,
                    durations_by_sha,
                    should_stop,
                    target_ids=target_ids,
                )
                if not ok:
                    return False, err_code, err_hint
            else:
                matched = self._refresh_visual_matches_for_lib(
                    lib_id,
                    unmatched_shas,
                    blobs,
                    durations_by_sha,
                    int(time.time()),
                )
                total_matched = (
                    self._count_visual_matches_for_libs(target_ids)
                    if len(target_ids) > 1
                    else matched
                )
                with self._lock:
                    self._visual_job["matched"] = total_matched

        if scope != "full" or should_stop():
            return not should_stop(), None, None

        # Pass 2: Full incremental fingerprint scan across remaining Vault blobs + Photos assets.
        with self._lock:
            self._visual_job["pass_name"] = "full"

        self._fingerprint_vault_blobs(unmatched_shas, blobs, durations_by_sha, should_stop)
        if should_stop():
            self._refresh_matches_if_lib_hashed(
                lib_id, target_ids, unmatched_shas, blobs, durations_by_sha
            )
            return False, None, None

        conn = connect_enrich(self.vault_dir, readonly=True)
        try:
            p2_total_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM photos_library_assets
                WHERE library_id = ?
                  AND is_trashed = 0
                  AND is_hidden = 0
                """,
                (lib_id,),
            ).fetchone()
            p2_total_all = int(p2_total_row["cnt"] or 0) if p2_total_row is not None else 0
            p2_rows = conn.execute(
                """
                SELECT asset_uuid, rel_orig_path, media_kind
                FROM photos_library_assets
                WHERE library_id = ?
                  AND visual_checked_at IS NULL
                  AND is_trashed = 0
                  AND is_hidden = 0
                ORDER BY asset_uuid
                """,
                (lib_id,),
            ).fetchall()
            p2_assets = [
                (str(r["asset_uuid"]), str(r["rel_orig_path"] or ""), int(r["media_kind"] or 0))
                for r in p2_rows
            ]
        finally:
            conn.close()

        p2_already_checked = max(0, p2_total_all - len(p2_assets))
        with self._lock:
            self._visual_job["assets_total"] = p2_total_all
            self._visual_job["assets_done"] = p2_already_checked

        if p2_assets:
            ok, err_code, err_hint = self._fetch_and_store_thumb_batches(
                lib,
                p2_assets,
                unmatched_shas,
                blobs,
                durations_by_sha,
                should_stop,
                target_ids=target_ids,
            )
            if not ok:
                return False, err_code, err_hint
        else:
            matched = self._refresh_visual_matches_for_lib(
                lib_id,
                unmatched_shas,
                blobs,
                durations_by_sha,
                int(time.time()),
            )
            total_matched = (
                self._count_visual_matches_for_libs(target_ids)
                if len(target_ids) > 1
                else matched
            )
            with self._lock:
                self._visual_job["matched"] = total_matched

        return True, None, None

    def _run_visual_scan_worker(
        self,
        targets: list[dict[str, str]],
        scope: str,
        eff_settings: Any | None,
    ) -> None:
        should_stop = lambda: self._visual_cancel_event.is_set() or self._stop_event.is_set()
        err_code: str | None = None
        err_msg: str | None = None
        target_ids = [lib["id"] for lib in targets]
        try:
            blobs = _collect_vault_media_blobs(self.vault_dir, overlay_dir=self.overlay_dir)
            agg = _aggregate_vault_media_items(self.vault_dir, overlay_dir=self.overlay_dir)
            durations_by_sha = {sha: float(it.get("duration_s") or 0.0) for sha, it in agg.items()}
            for lib in targets:
                if should_stop():
                    break
                ok, code, hint = self._scan_library_visual(
                    lib,
                    scope,
                    blobs,
                    durations_by_sha,
                    should_stop,
                    all_target_ids=target_ids,
                )
                if not ok:
                    err_code = code
                    err_msg = hint
                    break
        except Exception as exc:
            err_code = "visual_scan_error"
            err_msg = str(exc)
        finally:
            cancelled = should_stop()
            with self._lock:
                if cancelled and err_code is None:
                    self._visual_job["pass_name"] = "cancelled"
                    self._visual_job["error_code"] = "cancelled"
                    self._visual_job["error"] = "Visual scan cancelled."
                elif err_code is not None:
                    self._visual_job["pass_name"] = "error"
                    self._visual_job["error_code"] = err_code
                    self._visual_job["error"] = err_msg
                else:
                    self._visual_job["pass_name"] = "done"
                self._visual_job["running"] = False
                self._visual_job["finished_at"] = int(time.time())

    def fetch_asset_preview_thumb(
        self,
        library_id: str,
        asset_uuid: str,
        *,
        settings: Any | None = None,
    ) -> tuple[int, bytes | dict[str, Any]]:
        """Stream a 480px JPEG preview thumbnail from Apple Photos into RAM only."""
        eff_settings = settings if settings is not None else self.settings
        libs = self._effective_libraries(eff_settings)
        lib_id_clean = str(library_id or "").strip()
        uuid_clean = str(asset_uuid or "").strip()
        target_lib = next((lib for lib in libs if lib["id"] == lib_id_clean), None)
        if target_lib is None:
            return 404, {"error_code": "unknown_library", "error": "Unknown Photos library."}
        if not uuid_clean or ".." in uuid_clean or "/" in uuid_clean or "\\" in uuid_clean:
            return 404, {"error_code": "not_found", "error": "Invalid asset UUID."}
        if not has_enrich_db(self.vault_dir):
            return 404, {"error_code": "not_found", "error": "Asset not found."}

        conn = connect_enrich(self.vault_dir, readonly=True)
        try:
            if not _has_photos_sync_tables(conn):
                return 404, {"error_code": "not_found", "error": "Asset not found."}
            row = conn.execute(
                """
                SELECT rel_orig_path
                FROM photos_library_assets
                WHERE library_id = ?
                  AND asset_uuid = ?
                  AND is_trashed = 0
                  AND is_hidden = 0
                """,
                (lib_id_clean, uuid_clean),
            ).fetchone()
            if row is None:
                return 404, {"error_code": "not_found", "error": "Asset not found."}
            rel_orig_path = str(row["rel_orig_path"] or "")
        finally:
            conn.close()

        try:
            mode, ssh_host, norm_path = _validate_photos_source_config(
                target_lib["mode"],
                target_lib["ssh_host"],
                target_lib["library_path"],
            )
        except ValueError as exc:
            return 400, {"error_code": "invalid_config", "error": str(exc)}

        cmd = _build_photos_index_cmd(
            "preview-thumb",
            mode,
            ssh_host,
            norm_path,
            uuid_clean,
            rel_orig_path,
        )
        try:
            rc, stdout, stderr = _invoke_runner(self._runner, cmd)
        except Exception as exc:
            if mode == "ssh":
                return 503, {"error_code": "host_unreachable", "error": str(exc)}
            return 404, {"error_code": "not_found", "error": str(exc)}

        if rc != 0:
            code, reachable, hint = _classify_extract_error(mode, ssh_host, norm_path, rc, stderr)
            if not reachable or code == "host_unreachable":
                return 503, {"error_code": "host_unreachable", "error": hint}
            return 404, {"error_code": "not_found", "error": hint}

        for line in (stdout or "").splitlines():
            if line.startswith("PREVIEW\t"):
                b64 = line.split("\t", 1)[1].strip()
                if b64:
                    try:
                        jpeg_bytes = base64.b64decode(b64)
                    except Exception:
                        break
                    if jpeg_bytes:
                        return 200, jpeg_bytes

        return 404, {"error_code": "not_found", "error": "Preview thumbnail unavailable."}

    def cancel(self) -> dict[str, Any]:
        with self._lock:
            active = (
                self._running
                or bool(self._save_job.get("running"))
                or bool(self._visual_job.get("running"))
            )
            self._cancel_event.set()
            self._save_cancel_event.set()
            self._visual_cancel_event.set()
        return {"ok": True, "cancelling": active}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            active = (
                self._running
                or bool(self._save_job.get("running"))
                or bool(self._visual_job.get("running"))
            )
            self._cancel_event.set()
            self._save_cancel_event.set()
            self._visual_cancel_event.set()
            self._stop_event.set()
            self._wake_event.set()
        return {"ok": True, "cancelling": active}

    def status(self, settings: Any | None = None) -> dict[str, Any]:
        s = settings if settings is not None else self.settings
        libs = self._effective_libraries(s)
        db_counts: dict[str, tuple[int, int, int, int]] = {}
        if has_enrich_db(self.vault_dir):
            conn = connect_enrich(self.vault_dir, readonly=True)
            try:
                if _has_photos_sync_tables(conn):
                    has_dhash_col = _has_column(conn, "photos_library_assets", "dhash_hex")
                    dhash_expr = (
                        "SUM(CASE WHEN dhash_hex IS NOT NULL THEN 1 ELSE 0 END)"
                        if has_dhash_col
                        else "0"
                    )
                    for r in conn.execute(
                        f"""
                        SELECT library_id, COUNT(*) AS cnt, {dhash_expr} AS vis_idx_cnt
                        FROM photos_library_assets
                        WHERE is_trashed = 0 AND is_hidden = 0
                        GROUP BY library_id
                        """
                    ).fetchall():
                        db_counts[str(r["library_id"])] = (
                            int(r["cnt"] or 0),
                            0,
                            int(r["vis_idx_cnt"] or 0),
                            0,
                        )
                    for r in conn.execute(
                        """
                        SELECT m.library_id, COUNT(DISTINCT m.sha256) AS cnt
                        FROM photos_asset_matches m
                        JOIN photos_library_assets a
                          ON a.library_id = m.library_id AND a.asset_uuid = m.asset_uuid
                        WHERE m.match_kind = 'exact'
                          AND a.is_trashed = 0
                          AND a.is_hidden = 0
                        GROUP BY m.library_id
                        """
                    ).fetchall():
                        lid = str(r["library_id"])
                        acnt, _, vidx, vmat = db_counts.get(lid, (0, 0, 0, 0))
                        db_counts[lid] = (acnt, int(r["cnt"] or 0), vidx, vmat)
                    for r in conn.execute(
                        """
                        SELECT m.library_id, COUNT(DISTINCT m.sha256) AS cnt
                        FROM photos_asset_matches m
                        JOIN photos_library_assets a
                          ON a.library_id = m.library_id AND a.asset_uuid = m.asset_uuid
                        WHERE m.match_kind = 'visual'
                          AND a.is_trashed = 0
                          AND a.is_hidden = 0
                          AND NOT EXISTS (
                              SELECT 1
                              FROM photos_asset_matches e
                              JOIN photos_library_assets ea
                                ON ea.library_id = e.library_id AND ea.asset_uuid = e.asset_uuid
                              WHERE e.sha256 = m.sha256
                                AND e.library_id = m.library_id
                                AND e.match_kind = 'exact'
                                AND ea.is_trashed = 0
                                AND ea.is_hidden = 0
                          )
                        GROUP BY m.library_id
                        """
                    ).fetchall():
                        lid = str(r["library_id"])
                        acnt, mcnt, vidx, _ = db_counts.get(lid, (0, 0, 0, 0))
                        db_counts[lid] = (acnt, mcnt, vidx, int(r["cnt"] or 0))
            finally:
                conn.close()

        with self._lock:
            lib_items: list[dict[str, Any]] = []
            total_assets = 0
            total_matched = 0
            for lib in libs:
                lid = lib["id"]
                mem = self._lib_states.get(lid, {})
                db_assets, db_matched, db_vis_idx, db_vis_matched = db_counts.get(lid, (0, 0, 0, 0))
                asset_count = max(int(mem.get("asset_count") or 0), db_assets)
                matched_count = db_matched if has_enrich_db(self.vault_dir) else int(mem.get("matched_count") or 0)
                total_assets += asset_count
                total_matched += matched_count
                lib_items.append(
                    {
                        "id": lid,
                        "label": lib["label"],
                        "mode": lib["mode"],
                        "ssh_host": lib["ssh_host"],
                        "library_path": lib["library_path"],
                        "state": mem.get("state") or ("done" if db_assets > 0 else "idle"),
                        "last_sync_ts": mem.get("last_sync_ts"),
                        "last_check_ts": mem.get("last_check_ts"),
                        "asset_count": asset_count,
                        "matched_count": matched_count,
                        "visual_indexed_count": db_vis_idx,
                        "visual_matched_count": db_vis_matched,
                        "error_code": mem.get("error_code"),
                        "error_hint": mem.get("error_hint") or "",
                    }
                )

            return {
                "running": self._running,
                "stage": self._stage,
                "error": self._error,
                "libraries": lib_items,
                "total_assets": total_assets,
                "total_matched": total_matched,
                "save_job": self._snapshot_save_job_locked(),
                "visual_job": self._snapshot_visual_job_locked(),
                "photos_sync_enabled": bool(getattr(s, "photos_sync_enabled", True)) if s is not None else True,
                "photos_sync_interval_s": int(getattr(s, "photos_sync_interval_s", 900)) if s is not None else 900,
                "photos_import_album": str(getattr(s, "photos_import_album", "WhatsApp Vault")) if s is not None else "WhatsApp Vault",
            }
