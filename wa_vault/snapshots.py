# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""SQLite row-level diff snapshot archive for lossless backup reparsing (v2)."""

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
FORMAT_VERSION = 2
MAX_CHAIN_DEPTH = 30

_PACK_MAGIC = b"WAVSNAP2"
_PACK_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_COLLATE_RE = re.compile(
    r'\bCOLLATE\s+(?:"([^"]+)"|`([^`]+)`|([A-Za-z_][A-Za-z0-9_]*))',
    re.IGNORECASE,
)
_BUILTIN_COLLATIONS = frozenset({"BINARY", "NOCASE", "RTRIM"})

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
_SQLITE_ROLES = frozenset({"chat", "contacts", "lid", "ext_chat", "addressbook", "manifest_db"})

# Pack entry types
_ENTRY_RAW_FILE = 1
_ENTRY_UNCHANGED = 2
_ENTRY_SQLITE_DELTA = 3

# SQLite delta opcodes
_OP_DROP_TABLE = 1
_OP_REPLACE_TABLE = 2
_OP_PK_DELTA = 3

# Tagged value codec tags (never uses pickle)
_TAG_NULL = 0
_TAG_INT64 = 1
_TAG_FLOAT64 = 2
_TAG_STR = 3
_TAG_BYTES = 4
_TAG_BIGINT = 5

_INDEX_SCHEMA_SQL = """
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


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _fallback_collate(a: str, b: str) -> int:
    return (a > b) - (a < b)


def _register_collations_from_sql(conn: sqlite3.Connection, sql_texts: list[str]) -> None:
    seen: set[str] = set()
    for sql in sql_texts:
        if not sql:
            continue
        for match in _COLLATE_RE.finditer(sql):
            name = match.group(1) or match.group(2) or match.group(3)
            if not name:
                continue
            upper = name.upper()
            if upper in _BUILTIN_COLLATIONS or upper in seen:
                continue
            seen.add(upper)
            conn.create_collation(name, _fallback_collate)


def _register_missing_collations(
    conn: sqlite3.Connection,
    *,
    schema_prefixes: tuple[str, ...] = ("main",),
    extra_sqls: tuple[str, ...] = (),
) -> None:
    sql_texts: list[str] = list(extra_sqls)
    for prefix in schema_prefixes:
        rows = conn.execute(
            f"SELECT sql FROM {_quote_ident(prefix)}.sqlite_master WHERE sql IS NOT NULL"
        ).fetchall()
        for row in rows:
            sql_texts.append(str(row[0]))
    _register_collations_from_sql(conn, sql_texts)


def _real_user_tables(conn: sqlite3.Connection, schema: str = "main") -> dict[str, str]:
    rows = conn.execute(
        f"SELECT name, sql FROM {_quote_ident(schema)}.sqlite_master "
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL "
        "ORDER BY name"
    ).fetchall()
    out: dict[str, str] = {}
    for name, sql in rows:
        sql_str = str(sql)
        if sql_str.lstrip().upper().startswith("CREATE VIRTUAL TABLE"):
            continue
        out[str(name)] = sql_str
    return out


def _table_columns_and_pk(
    conn: sqlite3.Connection,
    table_name: str,
    schema: str = "main",
) -> tuple[list[str], list[str]]:
    # PRAGMA table_info omits generated columns automatically.
    rows = conn.execute(
        f"PRAGMA {_quote_ident(schema)}.table_info({_quote_ident(table_name)})"
    ).fetchall()
    cols = [str(r[1]) for r in rows]
    pk_entries = sorted((int(r[5]), str(r[1])) for r in rows if int(r[5]) > 0)
    pk_cols = [name for _idx, name in pk_entries]
    return cols, pk_cols


def _collect_post_ddl(conn: sqlite3.Connection, schema: str = "main") -> list[tuple[str, str, str]]:
    rows = conn.execute(
        f"SELECT type, name, sql FROM {_quote_ident(schema)}.sqlite_master "
        "WHERE type IN ('index', 'view', 'trigger') "
        "AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL "
        "ORDER BY CASE type WHEN 'index' THEN 0 WHEN 'view' THEN 1 ELSE 2 END, name"
    ).fetchall()
    return [(str(t), str(n), str(s)) for t, n, s in rows]


def _encode_bytes(buf: bytearray, data: bytes) -> None:
    buf.extend(struct.pack("<I", len(data)))
    buf.extend(data)


def _decode_bytes(mv: memoryview, pos: int) -> tuple[bytes, int]:
    if pos + 4 > len(mv):
        raise ValueError("Truncated snapshot stream while reading byte length")
    length = struct.unpack_from("<I", mv, pos)[0]
    pos += 4
    end = pos + length
    if end > len(mv):
        raise ValueError("Truncated snapshot stream while reading byte payload")
    return bytes(mv[pos:end]), end


def _encode_str(buf: bytearray, text: str) -> None:
    _encode_bytes(buf, text.encode("utf-8"))


def _decode_str(mv: memoryview, pos: int) -> tuple[str, int]:
    raw, pos = _decode_bytes(mv, pos)
    return raw.decode("utf-8"), pos


def _encode_value(buf: bytearray, val: Any) -> None:
    if val is None:
        buf.append(_TAG_NULL)
    elif isinstance(val, int):
        if -9223372036854775808 <= val <= 9223372036854775807:
            buf.append(_TAG_INT64)
            buf.extend(struct.pack("<q", val))
        else:
            byte_len = max(1, (val.bit_length() + 8) // 8)
            raw = val.to_bytes(byte_len, "big", signed=True)
            buf.append(_TAG_BIGINT)
            _encode_bytes(buf, raw)
    elif isinstance(val, float):
        buf.append(_TAG_FLOAT64)
        buf.extend(struct.pack("<d", val))
    elif isinstance(val, str):
        buf.append(_TAG_STR)
        _encode_str(buf, val)
    elif isinstance(val, (bytes, bytearray, memoryview)):
        buf.append(_TAG_BYTES)
        _encode_bytes(buf, bytes(val))
    else:
        raise TypeError(f"Unsupported SQLite value type: {type(val).__name__}")


def _decode_value(mv: memoryview, pos: int) -> tuple[Any, int]:
    if pos >= len(mv):
        raise ValueError("Truncated snapshot stream while reading value tag")
    tag = mv[pos]
    pos += 1
    if tag == _TAG_NULL:
        return None, pos
    if tag == _TAG_INT64:
        if pos + 8 > len(mv):
            raise ValueError("Truncated snapshot stream while reading int64")
        return struct.unpack_from("<q", mv, pos)[0], pos + 8
    if tag == _TAG_FLOAT64:
        if pos + 8 > len(mv):
            raise ValueError("Truncated snapshot stream while reading float64")
        return struct.unpack_from("<d", mv, pos)[0], pos + 8
    if tag == _TAG_STR:
        return _decode_str(mv, pos)
    if tag == _TAG_BYTES:
        return _decode_bytes(mv, pos)
    if tag == _TAG_BIGINT:
        raw, pos = _decode_bytes(mv, pos)
        return int.from_bytes(raw, "big", signed=True), pos
    raise ValueError(f"Unknown snapshot value tag: {tag}")


def _encode_row(row: tuple[Any, ...]) -> bytes:
    buf = bytearray()
    for val in row:
        _encode_value(buf, val)
    return bytes(buf)


def _sqlite_logical_digest(db_path: Path) -> str:
    """Compute a VACUUM-independent SHA-256 digest of all user tables and post-DDL."""
    hasher = hashlib.sha256()
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        _register_missing_collations(conn)
        tables = _real_user_tables(conn)
        hasher.update(struct.pack("<I", len(tables)))
        for tbl_name, tbl_sql in tables.items():
            cols, pk_cols = _table_columns_and_pk(conn, tbl_name)
            hasher.update(b"T")
            hasher.update(tbl_name.encode("utf-8"))
            hasher.update(b"\x00")
            hasher.update(tbl_sql.encode("utf-8"))
            hasher.update(b"\x00")
            hasher.update(json.dumps(cols).encode("utf-8"))
            hasher.update(b"\x00")

            if not cols:
                continue
            select_cols = ", ".join(_quote_ident(c) for c in cols)
            quoted_tbl = _quote_ident(tbl_name)
            if pk_cols:
                order_by = ", ".join(f"{_quote_ident(c)} COLLATE BINARY" for c in pk_cols)
                cur = conn.execute(f"SELECT {select_cols} FROM {quoted_tbl} ORDER BY {order_by}")
                row_count = 0
                for row in cur:
                    row_bytes = _encode_row(row)
                    hasher.update(struct.pack("<I", len(row_bytes)))
                    hasher.update(row_bytes)
                    row_count += 1
                hasher.update(struct.pack("<Q", row_count))
            else:
                encoded_rows = sorted(
                    _encode_row(row)
                    for row in conn.execute(f"SELECT {select_cols} FROM {quoted_tbl}")
                )
                for row_bytes in encoded_rows:
                    hasher.update(struct.pack("<I", len(row_bytes)))
                    hasher.update(row_bytes)
                hasher.update(struct.pack("<Q", len(encoded_rows)))

        post_ddl = _collect_post_ddl(conn)
        hasher.update(b"D")
        hasher.update(json.dumps(post_ddl).encode("utf-8"))
    finally:
        conn.close()
    return hasher.hexdigest()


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


def _pk_has_nulls(conn: sqlite3.Connection, schema: str, tbl_name: str, pk_cols: list[str]) -> bool:
    cond = " OR ".join(f"{_quote_ident(c)} IS NULL" for c in pk_cols)
    row = conn.execute(
        f"SELECT 1 FROM {_quote_ident(schema)}.{_quote_ident(tbl_name)} WHERE {cond} LIMIT 1"
    ).fetchone()
    return row is not None


def _compute_sqlite_delta(parent_db: Path, curr_db: Path) -> bytes:
    """Compute a compact row-level binary delta from parent_db to curr_db."""
    conn = sqlite3.connect(f"file:{curr_db}?mode=ro", uri=True)
    buf = bytearray()
    try:
        conn.execute("ATTACH DATABASE ? AS prev", (f"file:{parent_db}?mode=ro",))
        _register_missing_collations(conn, schema_prefixes=("main", "prev"))

        prev_tables = _real_user_tables(conn, "prev")
        curr_tables = _real_user_tables(conn, "main")

        ops: list[bytes] = []

        # Dropped tables
        for tbl_name in sorted(prev_tables):
            if tbl_name not in curr_tables:
                op = bytearray([_OP_DROP_TABLE])
                _encode_str(op, tbl_name)
                ops.append(bytes(op))

        # Added, schema-changed, no-PK, or PK-diffed tables
        for tbl_name in sorted(curr_tables):
            curr_sql = curr_tables[tbl_name]
            curr_cols, curr_pk = _table_columns_and_pk(conn, tbl_name, "main")
            prev_sql = prev_tables.get(tbl_name)
            use_replace = False
            if prev_sql is None or prev_sql != curr_sql:
                use_replace = True
            else:
                prev_cols, prev_pk = _table_columns_and_pk(conn, tbl_name, "prev")
                if prev_cols != curr_cols or prev_pk != curr_pk or not curr_pk:
                    use_replace = True

            if not use_replace:
                if _pk_has_nulls(conn, "main", tbl_name, curr_pk) or _pk_has_nulls(
                    conn, "prev", tbl_name, curr_pk
                ):
                    use_replace = True

            quoted_tbl = _quote_ident(tbl_name)
            if use_replace:
                if prev_sql is not None and prev_sql == curr_sql and not curr_pk:
                    prev_cols, _ = _table_columns_and_pk(conn, tbl_name, "prev")
                    if prev_cols == curr_cols:
                        sel = ", ".join(_quote_ident(c) for c in curr_cols)
                        prev_rows = sorted(
                            _encode_row(r)
                            for r in conn.execute(f"SELECT {sel} FROM prev.{quoted_tbl}")
                        )
                        curr_rows_raw = list(conn.execute(f"SELECT {sel} FROM main.{quoted_tbl}"))
                        curr_rows_enc = sorted(_encode_row(r) for r in curr_rows_raw)
                        if prev_rows == curr_rows_enc:
                            continue
                else:
                    sel = ", ".join(_quote_ident(c) for c in curr_cols)
                    curr_rows_raw = (
                        list(conn.execute(f"SELECT {sel} FROM main.{quoted_tbl}"))
                        if curr_cols
                        else []
                    )

                op = bytearray([_OP_REPLACE_TABLE])
                _encode_str(op, tbl_name)
                _encode_str(op, curr_sql)
                op.extend(struct.pack("<I", len(curr_cols)))
                for c in curr_cols:
                    _encode_str(op, c)
                op.extend(struct.pack("<Q", len(curr_rows_raw)))
                for row in curr_rows_raw:
                    for val in row:
                        _encode_value(op, val)
                ops.append(bytes(op))
                continue

            # PK-based SQL diff using C-speed LEFT JOIN against primary key index.
            join_cond = " AND ".join(
                f"p.{_quote_ident(c)} = c.{_quote_ident(c)}" for c in curr_pk
            )
            pk0 = _quote_ident(curr_pk[0])
            pk_sel = ", ".join(f"p.{_quote_ident(c)}" for c in curr_pk)
            deleted_pks = list(
                conn.execute(
                    f"SELECT {pk_sel} FROM prev.{quoted_tbl} p "
                    f"LEFT JOIN main.{quoted_tbl} c ON {join_cond} "
                    f"WHERE c.{pk0} IS NULL"
                )
            )

            col_sel = ", ".join(f"c.{_quote_ident(c)}" for c in curr_cols)
            diff_expr = " OR ".join(
                f"(typeof(c.{_quote_ident(c)}) != typeof(p.{_quote_ident(c)}) "
                f"OR c.{_quote_ident(c)} COLLATE BINARY IS NOT p.{_quote_ident(c)} COLLATE BINARY)"
                for c in curr_cols
            )
            where_clause = f"p.{pk0} IS NULL OR ({diff_expr})"
            upserted_rows = list(
                conn.execute(
                    f"SELECT {col_sel} FROM main.{quoted_tbl} c "
                    f"LEFT JOIN prev.{quoted_tbl} p ON {join_cond} "
                    f"WHERE {where_clause}"
                )
            )

            if not deleted_pks and not upserted_rows:
                continue

            op = bytearray([_OP_PK_DELTA])
            _encode_str(op, tbl_name)
            op.extend(struct.pack("<I", len(curr_pk)))
            for c in curr_pk:
                _encode_str(op, c)
            op.extend(struct.pack("<I", len(curr_cols)))
            for c in curr_cols:
                _encode_str(op, c)
            op.extend(struct.pack("<Q", len(deleted_pks)))
            for pk_row in deleted_pks:
                for val in pk_row:
                    _encode_value(op, val)
            op.extend(struct.pack("<Q", len(upserted_rows)))
            for row in upserted_rows:
                for val in row:
                    _encode_value(op, val)
            ops.append(bytes(op))

        buf.extend(struct.pack("<I", len(ops)))
        for op_bytes in ops:
            buf.extend(op_bytes)

        prev_post_ddl = _collect_post_ddl(conn, "prev")
        curr_post_ddl = _collect_post_ddl(conn, "main")
        if prev_post_ddl != curr_post_ddl:
            buf.append(1)
            buf.extend(struct.pack("<I", len(curr_post_ddl)))
            for obj_type, name, sql in curr_post_ddl:
                _encode_str(buf, obj_type)
                _encode_str(buf, name)
                _encode_str(buf, sql)
        else:
            buf.append(0)
    finally:
        conn.close()
    return bytes(buf)


def _apply_sqlite_delta(db_path: Path, delta_bytes: bytes) -> None:
    """Apply a row-level binary delta in-place to db_path inside one transaction."""
    mv = memoryview(delta_bytes)
    pos = 0
    if pos + 4 > len(mv):
        raise ValueError("Truncated SQLite delta header")
    op_count = struct.unpack_from("<I", mv, pos)[0]
    pos += 4

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA foreign_keys = OFF;")
        _register_missing_collations(conn)

        saved_post_ddl = _collect_post_ddl(conn)
        for obj_type, obj_name, _obj_sql in saved_post_ddl:
            if obj_type == "trigger":
                conn.execute(f"DROP TRIGGER IF EXISTS {_quote_ident(obj_name)}")

        conn.execute("BEGIN IMMEDIATE")
        for _ in range(op_count):
            if pos >= len(mv):
                raise ValueError("Truncated SQLite delta opcode")
            opcode = mv[pos]
            pos += 1
            if opcode == _OP_DROP_TABLE:
                tbl_name, pos = _decode_str(mv, pos)
                conn.execute(f"DROP TABLE IF EXISTS {_quote_ident(tbl_name)}")
            elif opcode == _OP_REPLACE_TABLE:
                tbl_name, pos = _decode_str(mv, pos)
                create_sql, pos = _decode_str(mv, pos)
                if pos + 4 > len(mv):
                    raise ValueError("Truncated REPLACE_TABLE col count")
                col_count = struct.unpack_from("<I", mv, pos)[0]
                pos += 4
                cols: list[str] = []
                for _c in range(col_count):
                    cname, pos = _decode_str(mv, pos)
                    cols.append(cname)
                if pos + 8 > len(mv):
                    raise ValueError("Truncated REPLACE_TABLE row count")
                row_count = struct.unpack_from("<Q", mv, pos)[0]
                pos += 8
                rows: list[tuple[Any, ...]] = []
                for _r in range(row_count):
                    vals = []
                    for _c in range(col_count):
                        v, pos = _decode_value(mv, pos)
                        vals.append(v)
                    rows.append(tuple(vals))
                _register_collations_from_sql(conn, [create_sql])
                conn.execute(f"DROP TABLE IF EXISTS {_quote_ident(tbl_name)}")
                conn.execute(create_sql)
                if rows and cols:
                    col_list = ", ".join(_quote_ident(c) for c in cols)
                    ph = ", ".join("?" for _ in cols)
                    conn.executemany(
                        f"INSERT INTO {_quote_ident(tbl_name)} ({col_list}) VALUES ({ph})",
                        rows,
                    )
            elif opcode == _OP_PK_DELTA:
                tbl_name, pos = _decode_str(mv, pos)
                if pos + 4 > len(mv):
                    raise ValueError("Truncated PK_DELTA pk count")
                pk_count = struct.unpack_from("<I", mv, pos)[0]
                pos += 4
                pk_cols: list[str] = []
                for _p in range(pk_count):
                    pname, pos = _decode_str(mv, pos)
                    pk_cols.append(pname)
                if pos + 4 > len(mv):
                    raise ValueError("Truncated PK_DELTA col count")
                col_count = struct.unpack_from("<I", mv, pos)[0]
                pos += 4
                cols = []
                for _c in range(col_count):
                    cname, pos = _decode_str(mv, pos)
                    cols.append(cname)
                if pos + 8 > len(mv):
                    raise ValueError("Truncated PK_DELTA deleted count")
                del_count = struct.unpack_from("<Q", mv, pos)[0]
                pos += 8
                deleted_pks: list[tuple[Any, ...]] = []
                for _d in range(del_count):
                    pk_vals = []
                    for _p in range(pk_count):
                        v, pos = _decode_value(mv, pos)
                        pk_vals.append(v)
                    deleted_pks.append(tuple(pk_vals))
                if pos + 8 > len(mv):
                    raise ValueError("Truncated PK_DELTA upserted count")
                ups_count = struct.unpack_from("<Q", mv, pos)[0]
                pos += 8
                upserted_rows: list[tuple[Any, ...]] = []
                for _u in range(ups_count):
                    row_vals = []
                    for _c in range(col_count):
                        v, pos = _decode_value(mv, pos)
                        row_vals.append(v)
                    upserted_rows.append(tuple(row_vals))

                col_index = {c: idx for idx, c in enumerate(cols)}
                pk_indices = [col_index[c] for c in pk_cols]
                # Delete both removed PKs and replaced PKs first to avoid UNIQUE swap collisions.
                pks_to_delete = deleted_pks + [
                    tuple(row[i] for i in pk_indices) for row in upserted_rows
                ]
                quoted_tbl = _quote_ident(tbl_name)
                if pks_to_delete:
                    where_pk = " AND ".join(f"{_quote_ident(c)} = ?" for c in pk_cols)
                    conn.executemany(
                        f"DELETE FROM {quoted_tbl} WHERE {where_pk}",
                        pks_to_delete,
                    )
                if upserted_rows:
                    col_list = ", ".join(_quote_ident(c) for c in cols)
                    ph = ", ".join("?" for _ in cols)
                    conn.executemany(
                        f"INSERT INTO {quoted_tbl} ({col_list}) VALUES ({ph})",
                        upserted_rows,
                    )
            else:
                raise ValueError(f"Unknown SQLite delta opcode: {opcode}")

        if pos >= len(mv):
            raise ValueError("Truncated SQLite delta post_ddl flag")
        has_post_ddl = mv[pos]
        pos += 1
        if has_post_ddl == 1:
            if pos + 4 > len(mv):
                raise ValueError("Truncated post_ddl count")
            ddl_count = struct.unpack_from("<I", mv, pos)[0]
            pos += 4
            new_ddl: list[tuple[str, str, str]] = []
            for _ in range(ddl_count):
                obj_type, pos = _decode_str(mv, pos)
                obj_name, pos = _decode_str(mv, pos)
                obj_sql, pos = _decode_str(mv, pos)
                new_ddl.append((obj_type, obj_name, obj_sql))
            existing_objs = conn.execute(
                "SELECT type, name FROM sqlite_master "
                "WHERE type IN ('index', 'view', 'trigger') "
                "AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL "
                "ORDER BY CASE type WHEN 'trigger' THEN 0 WHEN 'view' THEN 1 ELSE 2 END, name"
            ).fetchall()
            for obj_type, obj_name in existing_objs:
                conn.execute(f"DROP {str(obj_type).upper()} IF EXISTS {_quote_ident(str(obj_name))}")
            _register_collations_from_sql(conn, [sql for _t, _n, sql in new_ddl])
            for _obj_type, _obj_name, obj_sql in new_ddl:
                try:
                    conn.execute(obj_sql)
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if "no such module:" in msg:
                        continue
                    raise
        elif has_post_ddl == 0:
            existing_post = {(t, n) for t, n, _s in _collect_post_ddl(conn)}
            _register_collations_from_sql(conn, [sql for _t, _n, sql in saved_post_ddl])
            for obj_type, obj_name, obj_sql in saved_post_ddl:
                if (obj_type, obj_name) in existing_post:
                    continue
                try:
                    conn.execute(obj_sql)
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if "no such module:" in msg:
                        continue
                    raise
        else:
            raise ValueError(f"Invalid post_ddl flag: {has_post_ddl}")

        if pos != len(mv):
            raise ValueError(f"Trailing bytes in SQLite delta stream: {len(mv) - pos}")

        conn.commit()
        with db_path.open("rb") as hdr_fh:
            hdr = hdr_fh.read(20)
        if len(hdr) >= 20 and hdr[18] == 2 and hdr[19] == 2:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def _encode_pack(entries: list[tuple[str, int, bytes]]) -> bytes:
    buf = bytearray(_PACK_MAGIC)
    buf.extend(struct.pack("<I", len(entries)))
    for role, entry_type, payload in entries:
        _encode_str(buf, role)
        buf.append(entry_type)
        buf.extend(struct.pack("<Q", len(payload)))
        buf.extend(payload)
    return bytes(buf)


def _decode_pack(raw_pack: bytes) -> list[tuple[str, int, bytes]]:
    mv = memoryview(raw_pack)
    if len(mv) < len(_PACK_MAGIC) + 4 or bytes(mv[: len(_PACK_MAGIC)]) != _PACK_MAGIC:
        raise ValueError("Invalid snapshot pack magic")
    pos = len(_PACK_MAGIC)
    count = struct.unpack_from("<I", mv, pos)[0]
    pos += 4
    entries: list[tuple[str, int, bytes]] = []
    for _ in range(count):
        role, pos = _decode_str(mv, pos)
        if pos + 9 > len(mv):
            raise ValueError("Truncated pack entry header")
        entry_type = mv[pos]
        pos += 1
        payload_len = struct.unpack_from("<Q", mv, pos)[0]
        pos += 8
        end = pos + payload_len
        if end > len(mv):
            raise ValueError(f"Truncated pack payload for role {role!r}")
        entries.append((role, entry_type, bytes(mv[pos:end])))
        pos = end
    if pos != len(mv):
        raise ValueError(f"Trailing bytes in snapshot pack: {len(mv) - pos}")
    return entries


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
        "parent_id": row["parent_id"],
        "chain_depth": int(row["chain_depth"]),
        "format_version": int(row["format_version"]),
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
        "pack_rel": str(row["pack_rel"]),
        "files": json.loads(row["files_json"]),
        "saved_bytes": saved_bytes,
        "dedup_pct": dedup_pct,
    }


def _logical_sha_map(files_meta: dict[str, dict[str, Any]]) -> dict[str, str]:
    return {
        role: str(info.get("logical_sha256") or info["sha256"])
        for role, info in files_meta.items()
    }


def _safe_pack_filename(snapshot_id: str) -> str:
    stem = _PACK_SAFE_RE.sub("_", snapshot_id).strip("._-")[:48] or "snapshot"
    sid_hash = hashlib.sha256(snapshot_id.encode("utf-8")).hexdigest()[:12]
    return f"{stem}-{sid_hash}.pack"


def _pick_parent_row(conn: sqlite3.Connection, device_udid: str | None) -> sqlite3.Row | None:
    if device_udid:
        row = conn.execute(
            "SELECT * FROM snapshots WHERE device_udid = ? AND chain_depth < ? "
            "ORDER BY snapshot_date DESC, created_at DESC LIMIT 1",
            (device_udid, MAX_CHAIN_DEPTH),
        ).fetchone()
        if row is not None:
            return row
    return conn.execute(
        "SELECT * FROM snapshots WHERE chain_depth < ? "
        "ORDER BY snapshot_date DESC, created_at DESC LIMIT 1",
        (MAX_CHAIN_DEPTH,),
    ).fetchone()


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
    """Archive backup metadata files as a base snapshot or SQLite row-level delta."""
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
        tmp_root = Path(tmpdir)
        filtered_manifest = tmp_root / "Manifest.db"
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
        for role, path in role_paths:
            kind = "sqlite" if role in _SQLITE_ROLES else "blob"
            file_sha = _sha256_file(path)
            logical_sha = _sqlite_logical_digest(path) if kind == "sqlite" else file_sha
            files_meta[role] = {
                "filename": _CANONICAL_ROLE_FILENAMES[role],
                "kind": kind,
                "raw_bytes": path.stat().st_size,
                "sha256": file_sha,
                "logical_sha256": logical_sha,
                "mode": "raw",
            }

        digest_h = hashlib.sha256()
        for role in sorted(files_meta):
            digest_h.update(f"{role}:{files_meta[role]['logical_sha256']}\n".encode("utf-8"))
        content_digest = digest_h.hexdigest()
        target_logical_map = _logical_sha_map(files_meta)

        conn = _connect_index(_index_path(vault_dir))
        new_pack_path: Path | None = None
        try:
            existing_rows = conn.execute(
                "SELECT * FROM snapshots WHERE source_id = ?",
                (source_id,),
            ).fetchall()
            for row in existing_rows:
                if _logical_sha_map(json.loads(row["files_json"])) == target_logical_map:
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

            parent_row = _pick_parent_row(conn, device_udid)
            parent_id: str | None = str(parent_row["snapshot_id"]) if parent_row is not None else None
            chain_depth = int(parent_row["chain_depth"]) + 1 if parent_row is not None else 0
            parent_files: dict[str, dict[str, Any]] = (
                json.loads(parent_row["files_json"]) if parent_row is not None else {}
            )
        finally:
            conn.close()

        pack_entries: list[tuple[str, int, bytes]] = []
        if parent_id is None:
            for role, path in role_paths:
                files_meta[role]["mode"] = "raw"
                pack_entries.append((role, _ENTRY_RAW_FILE, path.read_bytes()))
        else:
            parent_dir = tmp_root / "parent_restored"
            restored_parent = restore_reparse_snapshot(vault_dir, parent_id, parent_dir)
            for role, path in role_paths:
                pmeta = parent_files.get(role)
                if (
                    pmeta is not None
                    and str(pmeta.get("logical_sha256") or pmeta["sha256"])
                    == files_meta[role]["logical_sha256"]
                ):
                    files_meta[role]["mode"] = "unchanged"
                    pack_entries.append((role, _ENTRY_UNCHANGED, b""))
                elif (
                    files_meta[role]["kind"] == "sqlite"
                    and role in restored_parent
                    and pmeta is not None
                ):
                    delta = _compute_sqlite_delta(restored_parent[role], path)
                    files_meta[role]["mode"] = "sqlite_delta"
                    pack_entries.append((role, _ENTRY_SQLITE_DELTA, delta))
                else:
                    files_meta[role]["mode"] = "raw"
                    pack_entries.append((role, _ENTRY_RAW_FILE, path.read_bytes()))

        safe_pack_name = _safe_pack_filename(snapshot_id)
        pack_rel = f"packs/{safe_pack_name}"
        pack_path = snapshots_dir / pack_rel
        tmp_pack = packs_dir / f"{safe_pack_name}.tmp"
        try:
            compressed_pack = _compress(_encode_pack(pack_entries), chosen_algo)
            tmp_pack.write_bytes(compressed_pack)
            chmod_private(tmp_pack)
            os.replace(tmp_pack, pack_path)
            new_pack_path = pack_path
            pack_bytes = pack_path.stat().st_size
        except BaseException:
            tmp_pack.unlink(missing_ok=True)
            raise

        created_at = dt.datetime.now(tz=dt.timezone.utc).isoformat()
        total_raw_bytes = sum(int(m["raw_bytes"]) for m in files_meta.values())
        files_json = json.dumps(files_meta, sort_keys=True)

        conn = _connect_index(_index_path(vault_dir))
        try:
            try:
                conn.execute(
                    """
                    INSERT INTO snapshots (
                        snapshot_id, parent_id, chain_depth, source_id, label,
                        source_uri, device_name, device_udid, snapshot_date,
                        created_at, format_version, total_raw_bytes, pack_bytes,
                        pack_algo, pack_rel, files_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        snapshot_id,
                        parent_id,
                        chain_depth,
                        source_id,
                        label,
                        source_uri,
                        device_name,
                        device_udid,
                        snapshot_date,
                        created_at,
                        FORMAT_VERSION,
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
    """Reconstruct all files of an archived snapshot into out_dir and verify integrity."""
    idx_path = _index_path(vault_dir)
    if not idx_path.is_file():
        raise FileNotFoundError(f"Snapshot index not found for vault: {vault_dir}")

    snapshots_dir = _snapshots_dir(vault_dir)
    packs_root = (snapshots_dir / "packs").resolve()
    conn = _connect_index(idx_path, readonly=True)
    try:
        chain: list[sqlite3.Row] = []
        seen: set[str] = set()
        cur_id: str | None = snapshot_id
        while cur_id is not None:
            if cur_id in seen:
                raise ValueError(f"Cycle detected in snapshot parent chain at {cur_id!r}")
            seen.add(cur_id)
            row = conn.execute(
                "SELECT * FROM snapshots WHERE snapshot_id = ?",
                (cur_id,),
            ).fetchone()
            if row is None:
                if cur_id == snapshot_id:
                    raise FileNotFoundError(f"Snapshot not found: {snapshot_id}")
                raise FileNotFoundError(f"Parent snapshot missing: {cur_id}")
            chain.append(row)
            cur_id = str(row["parent_id"]) if row["parent_id"] is not None else None
        chain.reverse()
    finally:
        conn.close()

    out_dir.mkdir(parents=True, exist_ok=True)
    chmod_private(out_dir, is_dir=True)
    created_files: set[Path] = set()

    try:
        for row in chain:
            sid = str(row["snapshot_id"])
            pack_rel = str(row["pack_rel"])
            pack_algo = str(row["pack_algo"])
            files_meta: dict[str, dict[str, Any]] = json.loads(row["files_json"])
            pack_path = (snapshots_dir / pack_rel).resolve()
            if not pack_path.is_relative_to(packs_root):
                raise ValueError(f"Snapshot pack path escapes packs directory: {pack_rel!r}")
            if not pack_path.is_file():
                raise FileNotFoundError(f"Snapshot packfile not found: {pack_path}")
            entries = _decode_pack(_decompress(pack_path.read_bytes(), pack_algo))
            entries_by_role = {role: (etype, payload) for role, etype, payload in entries}

            # Remove files absent from this snapshot generation.
            expected_names = {str(m["filename"]) for m in files_meta.values()}
            for existing in list(created_files):
                if existing.name not in expected_names:
                    existing.unlink(missing_ok=True)
                    created_files.discard(existing)

            for role, fmeta in files_meta.items():
                if role not in entries_by_role:
                    raise ValueError(f"Missing pack entry for snapshot {sid!r}, role {role!r}")
                etype, payload = entries_by_role[role]
                target_path = out_dir / str(fmeta["filename"])
                if etype == _ENTRY_RAW_FILE:
                    target_path.write_bytes(payload)
                    chmod_private(target_path)
                    created_files.add(target_path)
                elif etype == _ENTRY_UNCHANGED:
                    if not target_path.is_file():
                        raise ValueError(
                            f"Missing base file for unchanged role {role!r} in snapshot {sid!r}"
                        )
                elif etype == _ENTRY_SQLITE_DELTA:
                    if not target_path.is_file():
                        raise ValueError(
                            f"Missing base SQLite file for delta role {role!r} in snapshot {sid!r}"
                        )
                    _apply_sqlite_delta(target_path, payload)
                    chmod_private(target_path)
                else:
                    raise ValueError(f"Unknown pack entry type {etype} for role {role!r}")

        target_row = chain[-1]
        is_base = target_row["parent_id"] is None
        target_files: dict[str, dict[str, Any]] = json.loads(target_row["files_json"])
        restored: dict[str, Path] = {}
        for role, fmeta in target_files.items():
            out_path = out_dir / str(fmeta["filename"])
            if not out_path.is_file():
                raise ValueError(f"Restored file missing for snapshot {snapshot_id!r}, role {role!r}")
            kind = str(fmeta.get("kind") or ("sqlite" if role in _SQLITE_ROLES else "blob"))
            mode = str(fmeta.get("mode") or "raw")
            if is_base or kind == "blob" or mode == "raw":
                actual_sha = _sha256_file(out_path)
                if actual_sha != str(fmeta["sha256"]):
                    raise ValueError(
                        f"Restored file checksum mismatch for snapshot {snapshot_id!r}, role {role!r}"
                    )
            else:
                expected_logical = str(fmeta.get("logical_sha256") or fmeta["sha256"])
                actual_logical = _sqlite_logical_digest(out_path)
                if actual_logical != expected_logical:
                    raise ValueError(
                        f"Restored SQLite logical checksum mismatch for "
                        f"snapshot {snapshot_id!r}, role {role!r}"
                    )
            restored[role] = out_path
        return restored
    except BaseException:
        for p in created_files:
            p.unlink(missing_ok=True)
        raise
