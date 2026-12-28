# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Content-addressed deduplicated snapshot archive for lossless backup reparsing."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib
import importlib.util
import json
import os
import re
import sqlite3
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Any

from wa_vault.crypto import chmod_private

SNAPSHOT_DIR_NAME = "snapshots"

_SQLITE_HEADER = b"SQLite format 3\x00"
_PACK_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_DEFAULT_WA_SHARED_DOMAIN = "AppDomainGroup-group.net.whatsapp.WhatsApp.shared"
_DEFAULT_HOME_DOMAIN = "HomeDomain"
_DEFAULT_ADDRESSBOOK_REL_PATH = "Library/AddressBook/AddressBook.sqlitedb"

_CANONICAL_ROLE_FILENAMES: dict[str, str] = {
    "chat": "ChatStorage.sqlite",
    "contacts": "ContactsV2.sqlite",
    "lid": "LID.sqlite",
    "ext_chat": "ExtChatDatabase.sqlite",
    "addressbook": "AddressBook.sqlitedb",
    "shared_plist": "group.net.whatsapp.WhatsApp.shared.plist",
    "manifest_db": "Manifest.db",
    "manifest_plist": "Manifest.plist",
}

_INDEX_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS snapshots (
    snapshot_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    label TEXT,
    source_uri TEXT,
    device_name TEXT,
    device_udid TEXT,
    snapshot_date TEXT,
    created_at TEXT NOT NULL,
    total_raw_bytes INTEGER NOT NULL,
    pack_bytes INTEGER NOT NULL,
    pack_algo TEXT NOT NULL,
    pack_rel TEXT,
    files_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chunks (
    hash BLOB PRIMARY KEY,
    pack_id TEXT NOT NULL,
    offset INTEGER NOT NULL,
    length INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshot_file_chunks (
    snapshot_id TEXT NOT NULL,
    role TEXT NOT NULL,
    algo TEXT NOT NULL,
    hashes_blob BLOB NOT NULL,
    PRIMARY KEY (snapshot_id, role)
);
"""


def default_pack_algo() -> str:
    """Return 'zstd' on Python 3.14+ with compression.zstd, else 'zlib'."""
    try:
        if importlib.util.find_spec("compression.zstd") is not None:
            return "zstd"
    except (ImportError, ModuleNotFoundError, ValueError):
        pass
    return "zlib"


def _compress(data: bytes, algo: str) -> bytes:
    if algo == "zlib":
        return zlib.compress(data, level=6)
    if algo == "zstd":
        try:
            zstd = importlib.import_module("compression.zstd")
        except ImportError as exc:
            raise ValueError("zstd compression requires Python 3.14+ (compression.zstd)") from exc
        return zstd.compress(data, level=6)
    raise ValueError(f"Unknown compression algorithm: {algo!r}")


def _decompress(data: bytes, algo: str) -> bytes:
    if algo == "zlib":
        try:
            return zlib.decompress(data)
        except zlib.error as exc:
            raise ValueError(f"Corrupt zlib stream: {exc}") from exc
    if algo == "zstd":
        try:
            zstd = importlib.import_module("compression.zstd")
        except ImportError as exc:
            raise ValueError("zstd decompression requires Python 3.14+ (compression.zstd)") from exc
        try:
            return zstd.decompress(data)
        except Exception as exc:
            raise ValueError(f"Corrupt zstd stream: {exc}") from exc
    raise ValueError(f"Unknown compression algorithm: {algo!r}")


def _sqlite_page_size(path: Path) -> int:
    """Detect SQLite page size from header bytes, or 65536 for non-SQLite files."""
    with path.open("rb") as fh:
        hdr = fh.read(18)
    if len(hdr) >= 18 and hdr.startswith(_SQLITE_HEADER):
        raw_sz = struct.unpack(">H", hdr[16:18])[0]
        page_sz = 65536 if raw_sz == 1 else raw_sz
        if 512 <= page_sz <= 65536 and (page_sz & (page_sz - 1)) == 0:
            return page_sz
        return 4096
    return 65536


def _write_filtered_manifest_db(
    src_manifest_db: Path,
    dst_path: Path,
    *,
    wa_shared_domain: str = _DEFAULT_WA_SHARED_DOMAIN,
    home_domain: str = _DEFAULT_HOME_DOMAIN,
    addressbook_rel_path: str = _DEFAULT_ADDRESSBOOK_REL_PATH,
) -> None:
    """Copy WhatsApp.shared and AddressBook rows from Manifest.db deterministically."""
    if dst_path.exists():
        dst_path.unlink()
    src_conn = sqlite3.connect(f"file:{src_manifest_db}?mode=ro", uri=True)
    dst_conn = sqlite3.connect(str(dst_path))
    try:
        schemas = src_conn.execute(
            "SELECT type, name, sql FROM sqlite_master "
            "WHERE ((type = 'table' AND name IN ('Files', 'Properties')) "
            "OR (type = 'index' AND tbl_name IN ('Files', 'Properties'))) "
            "AND sql IS NOT NULL "
            "ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END, name"
        ).fetchall()
        if not any(t == "table" and n == "Files" for t, n, _ in schemas):
            raise ValueError(f"Manifest.db is missing Files table: {src_manifest_db}")

        for obj_type, _name, sql in schemas:
            if obj_type == "table":
                dst_conn.execute(sql)

        files_cur = src_conn.execute(
            "SELECT * FROM Files "
            "WHERE domain = ? OR (domain = ? AND relativePath = ?) "
            "ORDER BY fileID, domain, relativePath",
            (wa_shared_domain, home_domain, addressbook_rel_path),
        )
        col_count = len(files_cur.description)
        placeholders = ",".join("?" for _ in range(col_count))
        rows = files_cur.fetchall()
        if rows:
            dst_conn.executemany(f"INSERT INTO Files VALUES ({placeholders})", rows)

        if any(t == "table" and n == "Properties" for t, n, _ in schemas):
            prop_cur = src_conn.execute("SELECT * FROM Properties ORDER BY rowid")
            p_count = len(prop_cur.description)
            p_ph = ",".join("?" for _ in range(p_count))
            p_rows = prop_cur.fetchall()
            if p_rows:
                dst_conn.executemany(f"INSERT INTO Properties VALUES ({p_ph})", p_rows)

        for obj_type, _name, sql in schemas:
            if obj_type == "index":
                dst_conn.execute(sql)

        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()
    chmod_private(dst_path)


def _snapshots_dir(vault_dir: Path) -> Path:
    return vault_dir / SNAPSHOT_DIR_NAME


def _index_path(vault_dir: Path) -> Path:
    return _snapshots_dir(vault_dir) / "index.sqlite"


def _connect_index(index_path: Path, *, readonly: bool = False) -> sqlite3.Connection:
    if readonly:
        conn = sqlite3.connect(f"file:{index_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return conn
    is_new = not index_path.exists()
    conn = sqlite3.connect(str(index_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.executescript(_INDEX_SCHEMA_SQL)
    if is_new:
        chmod_private(index_path)
    return conn


def _format_snapshot_row(row: sqlite3.Row) -> dict[str, Any]:
    total_raw_bytes = int(row["total_raw_bytes"])
    pack_bytes = int(row["pack_bytes"])
    saved_bytes = max(0, total_raw_bytes - pack_bytes)
    dedup_pct = round((saved_bytes / total_raw_bytes) * 100.0, 2) if total_raw_bytes > 0 else 0.0
    return {
        "snapshot_id": str(row["snapshot_id"]),
        "source_id": str(row["source_id"]),
        "label": row["label"],
        "source_uri": row["source_uri"],
        "device_name": row["device_name"],
        "device_udid": row["device_udid"],
        "snapshot_date": row["snapshot_date"],
        "created_at": str(row["created_at"]),
        "total_raw_bytes": total_raw_bytes,
        "pack_bytes": pack_bytes,
        "pack_algo": str(row["pack_algo"]),
        "pack_rel": row["pack_rel"],
        "files": json.loads(row["files_json"]),
        "saved_bytes": saved_bytes,
        "dedup_pct": dedup_pct,
    }


def _scan_file_chunks(path: Path) -> tuple[dict[str, Any], list[bytes]]:
    chunk_size = _sqlite_page_size(path)
    file_hasher = hashlib.sha256()
    chunk_hashes: list[bytes] = []
    raw_bytes = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            file_hasher.update(chunk)
            chunk_hashes.append(hashlib.sha256(chunk).digest())
            raw_bytes += len(chunk)
    meta = {
        "raw_bytes": raw_bytes,
        "sha256": file_hasher.hexdigest(),
        "chunk_size": chunk_size,
        "chunk_count": len(chunk_hashes),
    }
    return meta, chunk_hashes


def _sha256_map(files_meta: dict[str, dict[str, Any]]) -> dict[str, str]:
    return {role: str(info["sha256"]) for role, info in files_meta.items()}


def save_reparse_snapshot(
    vault_dir: Path,
    *,
    source_id: str,
    label: str | None = None,
    source_uri: str | None = None,
    device_name: str | None = None,
    device_udid: str | None = None,
    snapshot_date: str | None = None,
    manifest_db_path: Path,
    manifest_plist_path: Path | None = None,
    chat_db_path: Path,
    contacts_db_path: Path | None = None,
    addressbook_db_path: Path | None = None,
    lid_db_path: Path | None = None,
    ext_chat_db_path: Path | None = None,
    shared_plist_path: Path | None = None,
    wa_shared_domain: str = _DEFAULT_WA_SHARED_DOMAIN,
    home_domain: str = _DEFAULT_HOME_DOMAIN,
    addressbook_rel_path: str = _DEFAULT_ADDRESSBOOK_REL_PATH,
    algo: str | None = None,
) -> dict[str, Any]:
    """Archive a backup's metadata files into the deduplicated snapshot store."""
    chosen_algo = default_pack_algo() if algo is None else algo
    _compress(b"", chosen_algo)  # Fail fast on unsupported algo.

    if not chat_db_path.is_file():
        raise FileNotFoundError(f"ChatStorage.sqlite not found: {chat_db_path}")
    if not manifest_db_path.is_file():
        raise FileNotFoundError(f"Manifest.db not found: {manifest_db_path}")

    optional_inputs: list[tuple[str, Path | None]] = [
        ("contacts", contacts_db_path),
        ("lid", lid_db_path),
        ("ext_chat", ext_chat_db_path),
        ("addressbook", addressbook_db_path),
        ("shared_plist", shared_plist_path),
        ("manifest_plist", manifest_plist_path),
    ]
    for role, p in optional_inputs:
        if p is not None and not p.is_file():
            raise FileNotFoundError(f"Snapshot input for {role!r} not found: {p}")

    snapshots_dir = _snapshots_dir(vault_dir)
    packs_dir = snapshots_dir / "packs"
    snapshots_dir.mkdir(parents=True, exist_ok=True)
    chmod_private(snapshots_dir, is_dir=True)
    packs_dir.mkdir(parents=True, exist_ok=True)
    chmod_private(packs_dir, is_dir=True)

    with tempfile.TemporaryDirectory() as tmpdir:
        filtered_manifest = Path(tmpdir) / "Manifest.db"
        _write_filtered_manifest_db(
            manifest_db_path,
            filtered_manifest,
            wa_shared_domain=wa_shared_domain,
            home_domain=home_domain,
            addressbook_rel_path=addressbook_rel_path,
        )

        role_paths: list[tuple[str, Path]] = [("chat", chat_db_path)]
        for role, p in optional_inputs[:-1]:
            if p is not None:
                role_paths.append((role, p))
        role_paths.append(("manifest_db", filtered_manifest))
        if manifest_plist_path is not None:
            role_paths.append(("manifest_plist", manifest_plist_path))

        files_meta: dict[str, dict[str, Any]] = {}
        hashes_by_role: dict[str, list[bytes]] = {}
        for role, path in role_paths:
            meta, chunk_hashes = _scan_file_chunks(path)
            meta["filename"] = _CANONICAL_ROLE_FILENAMES[role]
            files_meta[role] = meta
            hashes_by_role[role] = chunk_hashes

        digest_h = hashlib.sha256()
        for role in sorted(files_meta):
            digest_h.update(f"{role}:{files_meta[role]['sha256']}\n".encode("utf-8"))
        content_digest = digest_h.hexdigest()
        target_sha_map = _sha256_map(files_meta)

        conn = _connect_index(_index_path(vault_dir))
        new_pack_path: Path | None = None
        try:
            existing_rows = conn.execute(
                "SELECT * FROM snapshots WHERE source_id = ?",
                (source_id,),
            ).fetchall()
            for row in existing_rows:
                if _sha256_map(json.loads(row["files_json"])) == target_sha_map:
                    res = _format_snapshot_row(row)
                    res["deduplicated"] = True
                    return res

            has_primary = conn.execute(
                "SELECT 1 FROM snapshots WHERE snapshot_id = ? LIMIT 1",
                (source_id,),
            ).fetchone()
            snapshot_id = source_id if has_primary is None else f"{source_id}-{content_digest[:8]}"

            collision_row = conn.execute(
                "SELECT * FROM snapshots WHERE snapshot_id = ?",
                (snapshot_id,),
            ).fetchone()
            if collision_row is not None:
                res = _format_snapshot_row(collision_row)
                res["deduplicated"] = True
                return res

            all_unique_hashes = list({h for hlist in hashes_by_role.values() for h in hlist})
            existing_chunks: set[bytes] = set()
            for i in range(0, len(all_unique_hashes), 500):
                batch = all_unique_hashes[i : i + 500]
                ph = ",".join("?" for _ in batch)
                for crow in conn.execute(f"SELECT hash FROM chunks WHERE hash IN ({ph})", batch):
                    existing_chunks.add(bytes(crow[0]))

            stream = bytearray()
            new_chunk_entries: dict[bytes, tuple[int, int]] = {}
            for role, path in role_paths:
                role_hashes = hashes_by_role[role]
                if not any(h not in existing_chunks and h not in new_chunk_entries for h in role_hashes):
                    continue
                chunk_size = int(files_meta[role]["chunk_size"])
                with path.open("rb") as fh:
                    for expected_hash in role_hashes:
                        chunk_bytes = fh.read(chunk_size)
                        if expected_hash in existing_chunks or expected_hash in new_chunk_entries:
                            continue
                        offset = len(stream) + 4
                        length = len(chunk_bytes)
                        stream.extend(struct.pack("<I", length))
                        stream.extend(chunk_bytes)
                        new_chunk_entries[expected_hash] = (offset, length)

            if new_chunk_entries:
                stem = _PACK_SAFE_RE.sub("_", snapshot_id).strip("._-")[:48] or "snapshot"
                sid_hash = hashlib.sha256(snapshot_id.encode("utf-8")).hexdigest()[:12]
                safe_pack_name = f"{stem}-{sid_hash}"
                pack_rel: str | None = f"packs/{safe_pack_name}.pack"
                pack_path = snapshots_dir / pack_rel
                tmp_pack = packs_dir / f"{safe_pack_name}.pack.tmp"
                try:
                    compressed_pack = _compress(bytes(stream), chosen_algo)
                    tmp_pack.write_bytes(compressed_pack)
                    chmod_private(tmp_pack)
                    os.replace(tmp_pack, pack_path)
                    new_pack_path = pack_path
                    pack_bytes = pack_path.stat().st_size
                except BaseException:
                    tmp_pack.unlink(missing_ok=True)
                    raise
            else:
                pack_rel = None
                pack_bytes = 0

            created_at = dt.datetime.now(tz=dt.timezone.utc).isoformat()
            total_raw_bytes = sum(int(m["raw_bytes"]) for m in files_meta.values())
            files_json = json.dumps(files_meta, sort_keys=True)

            try:
                if new_chunk_entries:
                    conn.executemany(
                        "INSERT INTO chunks (hash, pack_id, offset, length) VALUES (?, ?, ?, ?)",
                        [(h, snapshot_id, off, ln) for h, (off, ln) in new_chunk_entries.items()],
                    )
                conn.executemany(
                    "INSERT INTO snapshot_file_chunks (snapshot_id, role, algo, hashes_blob) VALUES (?, ?, ?, ?)",
                    [
                        (role_sid, role, chosen_algo, _compress(b"".join(hashes_by_role[role]), chosen_algo))
                        for role_sid in (snapshot_id,)
                        for role, _ in role_paths
                    ],
                )
                conn.execute(
                    """
                    INSERT INTO snapshots (
                        snapshot_id, source_id, label, source_uri, device_name,
                        device_udid, snapshot_date, created_at, total_raw_bytes,
                        pack_bytes, pack_algo, pack_rel, files_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        snapshot_id,
                        source_id,
                        label,
                        source_uri,
                        device_name,
                        device_udid,
                        snapshot_date,
                        created_at,
                        total_raw_bytes,
                        pack_bytes,
                        chosen_algo,
                        pack_rel,
                        files_json,
                    ),
                )
                conn.commit()
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except BaseException:
                conn.rollback()
                if new_pack_path is not None:
                    new_pack_path.unlink(missing_ok=True)
                raise

            saved_row = conn.execute(
                "SELECT * FROM snapshots WHERE snapshot_id = ?",
                (snapshot_id,),
            ).fetchone()
            assert saved_row is not None
            res = _format_snapshot_row(saved_row)
            res["deduplicated"] = False
            return res
        finally:
            conn.close()


def list_reparse_snapshots(vault_dir: Path) -> list[dict[str, Any]]:
    """Return archived snapshots ordered newest-first."""
    idx_path = _index_path(vault_dir)
    if not idx_path.is_file():
        return []
    conn = _connect_index(idx_path, readonly=True)
    try:
        rows = conn.execute(
            "SELECT * FROM snapshots ORDER BY snapshot_date DESC, created_at DESC"
        ).fetchall()
        return [_format_snapshot_row(r) for r in rows]
    finally:
        conn.close()


def snapshot_storage_summary(vault_dir: Path) -> dict[str, Any]:
    """Return aggregate storage and deduplication stats for archived snapshots."""
    snapshots = list_reparse_snapshots(vault_dir)
    total_raw_bytes = sum(s["total_raw_bytes"] for s in snapshots)
    pack_bytes = sum(s["pack_bytes"] for s in snapshots)
    idx_path = _index_path(vault_dir)
    index_bytes = idx_path.stat().st_size if idx_path.is_file() else 0
    saved_bytes = max(0, total_raw_bytes - pack_bytes)
    dedup_pct = round((saved_bytes / total_raw_bytes) * 100.0, 2) if total_raw_bytes > 0 else 0.0
    return {
        "snapshot_count": len(snapshots),
        "total_raw_bytes": total_raw_bytes,
        "pack_bytes": pack_bytes,
        "index_bytes": index_bytes,
        "total_disk_bytes": pack_bytes + index_bytes,
        "saved_bytes": saved_bytes,
        "dedup_pct": dedup_pct,
        "snapshots": snapshots,
    }


def restore_reparse_snapshot(vault_dir: Path, snapshot_id: str, out_dir: Path) -> dict[str, Path]:
    """Reconstruct all files of an archived snapshot into out_dir and verify SHA-256."""
    idx_path = _index_path(vault_dir)
    if not idx_path.is_file():
        raise FileNotFoundError(f"Snapshot index not found for vault: {vault_dir}")

    snapshots_dir = _snapshots_dir(vault_dir)
    conn = _connect_index(idx_path, readonly=True)
    try:
        snap_row = conn.execute(
            "SELECT * FROM snapshots WHERE snapshot_id = ?",
            (snapshot_id,),
        ).fetchone()
        if snap_row is None:
            raise FileNotFoundError(f"Snapshot not found: {snapshot_id}")

        files_meta: dict[str, dict[str, Any]] = json.loads(snap_row["files_json"])
        fc_rows = conn.execute(
            "SELECT role, algo, hashes_blob FROM snapshot_file_chunks WHERE snapshot_id = ?",
            (snapshot_id,),
        ).fetchall()
        file_chunks_by_role = {
            str(r["role"]): (str(r["algo"]), bytes(r["hashes_blob"]))
            for r in fc_rows
        }

        out_dir.mkdir(parents=True, exist_ok=True)
        chmod_private(out_dir, is_dir=True)

        pack_cache: dict[str, bytes] = {}
        pack_meta_cache: dict[str, tuple[str | None, str]] = {}
        restored: dict[str, Path] = {}

        for role, fmeta in files_meta.items():
            if role not in file_chunks_by_role:
                raise ValueError(f"Missing chunk manifest for snapshot {snapshot_id!r}, role {role!r}")
            role_algo, hashes_blob = file_chunks_by_role[role]
            raw_hashes = _decompress(hashes_blob, role_algo)
            expected_count = int(fmeta["chunk_count"])
            if len(raw_hashes) % 32 != 0 or (len(raw_hashes) // 32) != expected_count:
                raise ValueError(
                    f"Corrupt chunk hash list for snapshot {snapshot_id!r}, role {role!r}"
                )
            chunk_hashes = [raw_hashes[i : i + 32] for i in range(0, len(raw_hashes), 32)]

            unique_hashes = list(set(chunk_hashes))
            chunk_locs: dict[bytes, tuple[str, int, int]] = {}
            for i in range(0, len(unique_hashes), 500):
                batch = unique_hashes[i : i + 500]
                ph = ",".join("?" for _ in batch)
                for crow in conn.execute(
                    f"SELECT hash, pack_id, offset, length FROM chunks WHERE hash IN ({ph})",
                    batch,
                ):
                    chunk_locs[bytes(crow["hash"])] = (
                        str(crow["pack_id"]),
                        int(crow["offset"]),
                        int(crow["length"]),
                    )

            out_path = out_dir / str(fmeta["filename"])
            hasher = hashlib.sha256()
            written = 0
            try:
                with out_path.open("wb") as out_fh:
                    for h_bytes in chunk_hashes:
                        loc = chunk_locs.get(h_bytes)
                        if loc is None:
                            raise ValueError(
                                f"Missing chunk in index for snapshot {snapshot_id!r}, role {role!r}"
                            )
                        pack_id, offset, length = loc
                        if pack_id not in pack_cache:
                            if pack_id not in pack_meta_cache:
                                prow = conn.execute(
                                    "SELECT pack_rel, pack_algo FROM snapshots WHERE snapshot_id = ?",
                                    (pack_id,),
                                ).fetchone()
                                if prow is None or not prow["pack_rel"]:
                                    raise ValueError(f"Pack metadata missing for pack_id {pack_id!r}")
                                pack_meta_cache[pack_id] = (str(prow["pack_rel"]), str(prow["pack_algo"]))
                            pack_rel, pack_algo = pack_meta_cache[pack_id]
                            assert pack_rel is not None
                            pack_path = snapshots_dir / pack_rel
                            if not pack_path.is_file():
                                raise FileNotFoundError(f"Snapshot packfile not found: {pack_path}")
                            pack_cache[pack_id] = _decompress(pack_path.read_bytes(), pack_algo)

                        pack_buf = pack_cache[pack_id]
                        if offset < 0 or length < 0 or offset + length > len(pack_buf):
                            raise ValueError(
                                f"Chunk out of bounds in pack {pack_id!r}: "
                                f"offset={offset}, length={length}, pack_size={len(pack_buf)}"
                            )
                        chunk_data = pack_buf[offset : offset + length]
                        out_fh.write(chunk_data)
                        hasher.update(chunk_data)
                        written += len(chunk_data)

                if written != int(fmeta["raw_bytes"]) or hasher.hexdigest() != str(fmeta["sha256"]):
                    raise ValueError(
                        f"Restored file checksum mismatch for snapshot {snapshot_id!r}, role {role!r}"
                    )
            except BaseException:
                out_path.unlink(missing_ok=True)
                raise

            chmod_private(out_path)
            restored[role] = out_path

        return restored
    finally:
        conn.close()
