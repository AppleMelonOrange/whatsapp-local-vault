# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Read-only layered merger combining authoritative backup vault + live Desktop overlay."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import quote

from wa_vault.identity import IdentityResolver
from wa_vault.ingest import WA_SHARED_DOMAIN
from wa_vault.proto import extract_associated_parent_stanza
from wa_vault.schema import connect_vault

LIVE_OVERLAY_SUBDIR = "live_desktop"

_HAS_MEDIA_FILE = "(media_sha256 IS NOT NULL OR media_rel_path IS NOT NULL)"
_LINKS_WHERE = (
    "(link_title IS NOT NULL OR text LIKE '%http://%' OR text LIKE '%https://%' "
    "OR caption LIKE '%http://%' OR caption LIKE '%https://%')"
)


def resolve_overlay_dir(vault_dir: Path, override: Path | None = None) -> Path:
    """Return the live Desktop overlay directory for a vault."""
    if override is not None:
        return override.expanduser().resolve()
    return vault_dir / LIVE_OVERLAY_SUBDIR


def has_vault_db(vault_dir: Path | None) -> bool:
    return bool(vault_dir is not None and (vault_dir / "vault.sqlite").is_file())


def has_overlay_db(vault_dir: Path | None, overlay_dir: Path | None = None) -> bool:
    if vault_dir is None and overlay_dir is None:
        return False
    target = overlay_dir.expanduser().resolve() if overlay_dir is not None else resolve_overlay_dir(vault_dir)  # type: ignore[arg-type]
    return (target / "vault.sqlite").is_file()


def has_any_layer(vault_dir: Path | None, overlay_dir: Path | None = None) -> bool:
    return has_vault_db(vault_dir) or has_overlay_db(vault_dir, overlay_dir)


def empty_source_breakdown() -> dict[str, Any]:
    """Canonical empty shape for LayeredVaultReader.source_breakdown()."""
    return {
        "has_main": False,
        "has_live": False,
        "backup": {
            "messages": 0,
            "chats": 0,
            "media_files": 0,
            "media_bytes": 0,
            "backup_count": 0,
            "latest_snapshot_date": None,
        },
        "desktop": {
            "messages": 0,
            "enriched_backup_messages": 0,
            "chats": 0,
            "chats_synced": 0,
            "media_files": 0,
            "media_bytes": 0,
            "last_sync_at": None,
        },
        "total": {
            "messages": 0,
            "chats": 0,
            "media_files": 0,
            "media_bytes": 0,
        },
    }


def _ro_uri(db_path: Path) -> str:
    return f"file:{quote(str(db_path.resolve()), safe='/')}?mode=ro"


def timeline_predicate(
    anchor_ts: float | None,
    anchor_id: int,
    op: str,
    *,
    alias: str = "m",
    negate_id: bool = False,
) -> tuple[str, tuple[Any, ...]]:
    """Build SQLite keyset predicate for canonical (sent_ts, signed_id) ordering.

    Archive rows use positive IDs (+id) and live overlay rows use negative IDs (-id),
    so equal timestamps always sort overlay rows before archive rows consistently.
    """
    id_expr = f"(-{alias}.id)" if negate_id else f"{alias}.id"
    if op == "lt":
        if anchor_ts is not None:
            return (
                f"(({alias}.sent_ts < ?) OR ({alias}.sent_ts = ? AND {id_expr} < ?) OR {alias}.sent_ts IS NULL)",
                (anchor_ts, anchor_ts, anchor_id),
            )
        return (f"({alias}.sent_ts IS NULL AND {id_expr} < ?)", (anchor_id,))
    if op == "lte":
        if anchor_ts is not None:
            return (
                f"(({alias}.sent_ts < ?) OR ({alias}.sent_ts = ? AND {id_expr} <= ?) OR {alias}.sent_ts IS NULL)",
                (anchor_ts, anchor_ts, anchor_id),
            )
        return (f"({alias}.sent_ts IS NULL AND {id_expr} <= ?)", (anchor_id,))
    if op == "gt":
        if anchor_ts is not None:
            return (
                f"(({alias}.sent_ts > ?) OR ({alias}.sent_ts = ? AND {id_expr} > ?))",
                (anchor_ts, anchor_ts, anchor_id),
            )
        return (f"({alias}.sent_ts IS NOT NULL OR {id_expr} > ?)", (anchor_id,))
    raise ValueError(f"Unsupported timeline predicate op: {op!r}")


def _sort_key_asc(row: dict[str, Any]) -> tuple[int, float, int]:
    ts = row.get("sent_ts")
    if ts is None:
        return (0, 0.0, int(row["id"]))
    return (1, float(ts), int(row["id"]))


def _sort_key_desc(row: dict[str, Any]) -> tuple[int, float, int]:
    ts = row.get("sent_ts")
    if ts is None:
        return (0, 0.0, int(row["id"]))
    return (1, float(ts), int(row["id"]))


def _parse_json_obj(raw: Any) -> Any:
    if not raw:
        return None
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return None


def _normalize_sort(sort: str | None, allowed: tuple[str, ...], default: str) -> str:
    """Normalize an optional sort parameter to an allowed value or default."""
    val = (sort or "").strip().lower()
    return val if val in allowed else default


def _last_post_ts_key(ts: Any, *, asc: bool = False) -> tuple[int, float]:
    """Return a (null_rank, numeric_ts) key placing missing timestamps last."""
    if ts is None:
        return (1, 0.0)
    val = float(ts)
    return (0, val if asc else -val)


def _extract_first_stanza_id(data: Any) -> str:
    if not isinstance(data, dict):
        return ""
    for field in ("key_points", "decisions", "open_questions"):
        entries = data.get(field)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            stzs = entry.get("stanza_ids")
            if isinstance(stzs, list):
                for s in stzs:
                    if s and str(s).strip():
                        return str(s).strip()
            stz = entry.get("stanza_id")
            if stz and str(stz).strip():
                return str(stz).strip()
    for field in ("items", "receipts"):
        entries = data.get(field)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, dict):
                stz = entry.get("stanza_id")
                if stz and str(stz).strip():
                    return str(stz).strip()
    top_stz = data.get("stanza_id")
    if top_stz and str(top_stz).strip():
        return str(top_stz).strip()
    return ""


def _merge_chat_row(main_row: dict[str, Any] | None, live_row: dict[str, Any] | None, live_only_cnt: int) -> dict[str, Any]:
    if main_row is None:
        assert live_row is not None
        merged = dict(live_row)
        merged["message_count"] = int(merged.get("message_count") or 0)
        return merged
    merged = dict(main_row)
    if live_row is None:
        return merged
    merged["message_count"] = int(merged.get("message_count") or 0) + int(live_only_cnt)
    for ts_max_col in ("last_post_ts", "last_event_ts"):
        a = merged.get(ts_max_col)
        b = live_row.get(ts_max_col)
        if b is not None and (a is None or float(b) > float(a)):
            merged[ts_max_col] = b
    a_first = merged.get("first_post_ts")
    b_first = live_row.get("first_post_ts")
    if b_first is not None and (a_first is None or float(b_first) < float(a_first)):
        merged["first_post_ts"] = b_first
    for field in ("display_name", "avatar_sha256", "avatar_rel_path", "created_ts", "creator_jid", "owner_jid"):
        if not merged.get(field) and live_row.get(field):
            merged[field] = live_row[field]
    return merged


def _msg_base_select(table_prefix: str = "", *, negate_id: bool = False) -> str:
    m_tbl = f"{table_prefix}messages"
    id_col = "-m.id AS id" if negate_id else "m.id AS id"
    q_id_col = "-q.id AS quoted_row_id" if negate_id else "q.id AS quoted_row_id"
    return f"""
        SELECT
            {id_col},
            m.chat_jid,
            m.stanza_id,
            m.sent_ts,
            m.is_from_me,
            m.sender_jid,
            m.sender_name,
            m.msg_type,
            m.group_event_type,
            m.text,
            m.caption,
            m.quoted_stanza_id,
            m.quoted_sender_jid,
            m.quoted_preview,
            m.link_title,
            m.link_summary,
            m.media_rel_path,
            m.media_sha256,
            m.media_mime,
            m.media_filename,
            m.media_duration_s,
            m.media_size,
            m.is_starred,
            m.source_id,
            m.extra_json,
            {q_id_col},
            q.sender_name AS quoted_resolved_sender,
            q.is_from_me AS quoted_is_from_me,
            q.text AS quoted_text,
            q.caption AS quoted_caption,
            q.msg_type AS quoted_msg_type,
            q.media_sha256 AS quoted_media_sha256,
            q.media_filename AS quoted_media_filename
        FROM {m_tbl} m
        LEFT JOIN {m_tbl} q
            ON m.quoted_stanza_id IS NOT NULL
           AND q.chat_jid = m.chat_jid
           AND q.stanza_id = m.quoted_stanza_id
    """


_PEOPLE_VIDEO_SQL = (
    "(m.msg_type IN (2, 11) OR LOWER(COALESCE(NULLIF(m.media_mime, ''), b.mime, '')) LIKE 'video/%')"
)


def normalize_people_media_type(value: str | None) -> str:
    """Normalize People gallery media_type filter to 'all', 'photo', or 'video'."""
    norm = str(value or "").strip().lower()
    if norm in ("", "all"):
        return "all"
    if norm in ("photo", "photos", "image", "images"):
        return "photo"
    if norm in ("video", "videos"):
        return "video"
    raise ValueError("media_type must be 'all', 'photo', or 'video'.")


class LayeredVaultReader:
    """Strictly read-only unified reader over backup vault.sqlite + live Desktop overlay."""

    def __init__(self, vault_dir: Path, overlay_dir: Path | None = None) -> None:
        self.vault_dir = vault_dir
        self.overlay_dir = resolve_overlay_dir(vault_dir, overlay_dir)
        self.has_main = (self.vault_dir / "vault.sqlite").is_file()
        self.has_live = (self.overlay_dir / "vault.sqlite").is_file()
        if not self.has_main and not self.has_live:
            raise FileNotFoundError(f"No initialized vault or live overlay at {self.vault_dir}")

        self.main_conn: sqlite3.Connection | None = None
        self.overlay_conn: sqlite3.Connection | None = None
        self.enrich_conn: sqlite3.Connection | None = None
        if self.has_main:
            self.main_conn = connect_vault(self.vault_dir, readonly=True)
            if self.has_live:
                live_db = self.overlay_dir / "vault.sqlite"
                self.main_conn.execute(f"ATTACH DATABASE ? AS live", (_ro_uri(live_db),))
                self.overlay_conn = connect_vault(self.overlay_dir, readonly=True)
        else:
            self.overlay_conn = connect_vault(self.overlay_dir, readonly=True)

        from wa_vault.enrich import connect_enrich, ensure_enrich_migrated, has_enrich_db

        self.has_enrich = has_enrich_db(self.vault_dir)
        if self.has_enrich:
            ensure_enrich_migrated(self.vault_dir)
            self.enrich_conn = connect_enrich(self.vault_dir, readonly=True)

    def close(self) -> None:
        if self.enrich_conn is not None:
            try:
                self.enrich_conn.close()
            finally:
                self.enrich_conn = None
        if self.overlay_conn is not None:
            try:
                self.overlay_conn.close()
            finally:
                self.overlay_conn = None
        if self.main_conn is not None:
            try:
                self.main_conn.close()
            finally:
                self.main_conn = None

    def __enter__(self) -> "LayeredVaultReader":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    def _active_conn(self) -> sqlite3.Connection:
        if self.main_conn is not None:
            return self.main_conn
        assert self.overlay_conn is not None
        return self.overlay_conn

    def identity_resolver(
        self,
        jids: Any = None,
        chat_jids: Any = None,
    ) -> IdentityResolver:
        if self.has_main:
            assert self.main_conn is not None
            return IdentityResolver(
                self.main_conn,
                jids=jids,
                chat_jids=chat_jids,
                fallback_conn=self.overlay_conn,
            )
        assert self.overlay_conn is not None
        return IdentityResolver(self.overlay_conn, jids=jids, chat_jids=chat_jids)

    def _live_only_counts_by_chat(self) -> dict[str, int]:
        if not self.has_live:
            return {}
        if self.has_main:
            assert self.main_conn is not None
            return {
                str(r[0]): int(r[1] or 0)
                for r in self.main_conn.execute(
                    """
                    SELECT lm.chat_jid, COUNT(*)
                    FROM live.messages lm
                    LEFT JOIN messages m
                        ON m.chat_jid = lm.chat_jid AND m.stanza_id = lm.stanza_id
                    WHERE m.id IS NULL
                    GROUP BY lm.chat_jid
                    """
                ).fetchall()
            }
        assert self.overlay_conn is not None
        return {
            str(r[0]): int(r[1] or 0)
            for r in self.overlay_conn.execute(
                "SELECT chat_jid, COUNT(*) FROM messages GROUP BY chat_jid"
            ).fetchall()
        }

    def status_counts(self) -> dict[str, Any]:
        vault_chats = 0
        vault_messages = 0
        sources_count = 0
        live_chats = 0
        live_messages = 0
        desktop_only_messages = 0
        account_jid: str | None = None

        if self.has_main:
            assert self.main_conn is not None
            row = self.main_conn.execute(
                "SELECT COUNT(*) AS chats, COALESCE(SUM(message_count), 0) AS messages FROM chats"
            ).fetchone()
            vault_chats = int(row["chats"] or 0)
            vault_messages = int(row["messages"] or 0)
            sources_count = int(self.main_conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0] or 0)
            a_row = self.main_conn.execute(
                "SELECT DISTINCT account_jid FROM sources WHERE account_jid IS NOT NULL AND account_jid != ''"
            ).fetchone()
            account_jid = str(a_row[0]) if a_row and a_row[0] else None

        if self.has_live:
            assert self.overlay_conn is not None
            lrow = self.overlay_conn.execute(
                "SELECT COUNT(*) AS chats, COUNT(*) AS dummy FROM chats"
            ).fetchone()
            live_chats = int(lrow["chats"] or 0)
            live_messages = int(self.overlay_conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] or 0)
            if account_jid is None:
                a_row = self.overlay_conn.execute(
                    "SELECT DISTINCT account_jid FROM sources WHERE account_jid IS NOT NULL AND account_jid != ''"
                ).fetchone()
                account_jid = str(a_row[0]) if a_row and a_row[0] else None

        if self.has_main and self.has_live:
            assert self.main_conn is not None
            desktop_only_messages = int(
                self.main_conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM live.messages lm
                    LEFT JOIN messages m
                        ON m.chat_jid = lm.chat_jid AND m.stanza_id = lm.stanza_id
                    WHERE m.id IS NULL
                    """
                ).fetchone()[0]
                or 0
            )
            merged_chats = int(
                self.main_conn.execute(
                    "SELECT COUNT(*) FROM (SELECT chat_jid FROM chats UNION SELECT chat_jid FROM live.chats)"
                ).fetchone()[0]
                or 0
            )
            total_messages = vault_messages + desktop_only_messages
        elif self.has_live:
            desktop_only_messages = live_messages
            merged_chats = live_chats
            total_messages = live_messages
        else:
            merged_chats = vault_chats
            total_messages = vault_messages

        return {
            "chats": merged_chats,
            "messages": total_messages,
            "sources_count": sources_count + (1 if self.has_live else 0),
            "vault_chats": vault_chats,
            "vault_messages": vault_messages,
            "live_chats": live_chats,
            "live_messages": live_messages,
            "desktop_only_messages": desktop_only_messages,
            "has_main": self.has_main,
            "has_live": self.has_live,
            "account_jid": account_jid,
        }

    def source_breakdown(self) -> dict[str, Any]:
        """Compute exact Layer 1 (backup) vs Layer 2 (desktop delta) breakdown directly from SQLite."""
        result = empty_source_breakdown()
        result["has_main"] = self.has_main
        result["has_live"] = self.has_live

        if self.has_main:
            assert self.main_conn is not None
            backup_msgs = int(self.main_conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] or 0)
            backup_chats = int(self.main_conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0] or 0)
            b_media = self.main_conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM media_blobs"
            ).fetchone()
            backup_media_files = int(b_media[0] or 0)
            backup_media_bytes = int(b_media[1] or 0)
            b_src = self.main_conn.execute(
                "SELECT COUNT(*), MAX(snapshot_date) FROM sources"
            ).fetchone()
            result["backup"] = {
                "messages": backup_msgs,
                "chats": backup_chats,
                "media_files": backup_media_files,
                "media_bytes": backup_media_bytes,
                "backup_count": int(b_src[0] or 0),
                "latest_snapshot_date": str(b_src[1]) if b_src and b_src[1] else None,
            }

        if self.has_main and self.has_live:
            assert self.main_conn is not None
            assert self.overlay_conn is not None
            desktop_msgs = int(
                self.main_conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM live.messages lm
                    LEFT JOIN messages m
                        ON m.chat_jid = lm.chat_jid AND m.stanza_id = lm.stanza_id
                    WHERE m.id IS NULL
                    """
                ).fetchone()[0]
                or 0
            )
            enriched_msgs = int(
                self.main_conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM live.messages lm
                    JOIN messages m
                        ON m.chat_jid = lm.chat_jid AND m.stanza_id = lm.stanza_id
                    WHERE m.media_sha256 IS NULL AND lm.media_sha256 IS NOT NULL
                    """
                ).fetchone()[0]
                or 0
            )
            desktop_chats = int(
                self.main_conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM live.chats lc
                    LEFT JOIN chats c ON c.chat_jid = lc.chat_jid
                    WHERE c.chat_jid IS NULL
                    """
                ).fetchone()[0]
                or 0
            )
            chats_synced = int(self.overlay_conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0] or 0)
            d_media = self.main_conn.execute(
                """
                SELECT COUNT(*), COALESCE(SUM(lb.size), 0)
                FROM live.media_blobs lb
                LEFT JOIN media_blobs mb ON mb.sha256 = lb.sha256
                WHERE mb.sha256 IS NULL
                """
            ).fetchone()
            last_sync = self.overlay_conn.execute(
                "SELECT MAX(COALESCE(ingested_at, snapshot_date)) FROM sources"
            ).fetchone()
            result["desktop"] = {
                "messages": desktop_msgs,
                "enriched_backup_messages": enriched_msgs,
                "chats": desktop_chats,
                "chats_synced": chats_synced,
                "media_files": int(d_media[0] or 0),
                "media_bytes": int(d_media[1] or 0),
                "last_sync_at": str(last_sync[0]) if last_sync and last_sync[0] else None,
            }
        elif self.has_live:
            assert self.overlay_conn is not None
            desktop_msgs = int(self.overlay_conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] or 0)
            desktop_chats = int(self.overlay_conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0] or 0)
            d_media = self.overlay_conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM media_blobs"
            ).fetchone()
            last_sync = self.overlay_conn.execute(
                "SELECT MAX(COALESCE(ingested_at, snapshot_date)) FROM sources"
            ).fetchone()
            result["desktop"] = {
                "messages": desktop_msgs,
                "enriched_backup_messages": 0,
                "chats": desktop_chats,
                "chats_synced": desktop_chats,
                "media_files": int(d_media[0] or 0),
                "media_bytes": int(d_media[1] or 0),
                "last_sync_at": str(last_sync[0]) if last_sync and last_sync[0] else None,
            }

        b = result["backup"]
        d = result["desktop"]
        result["total"] = {
            "messages": int(b["messages"]) + int(d["messages"]),
            "chats": int(b["chats"]) + int(d["chats"]),
            "media_files": int(b["media_files"]) + int(d["media_files"]),
            "media_bytes": int(b["media_bytes"]) + int(d["media_bytes"]),
        }
        return result

    def _latest_visible_by_chat(
        self,
        conn: sqlite3.Connection,
        table_prefix: str,
        visible_sql_fn: Callable[[str], str],
        *,
        negate_id: bool = False,
    ) -> dict[str, dict[str, Any]]:
        m_tbl = f"{table_prefix}messages"
        id_expr = "-m.id AS id" if negate_id else "m.id AS id"
        id_order = "ASC" if negate_id else "DESC"
        rows = conn.execute(
            f"""
            SELECT chat_jid, id, sent_ts, is_from_me, sender_jid, sender_name, msg_type, text, caption, media_filename
            FROM (
                SELECT
                    m.chat_jid,
                    {id_expr},
                    m.sent_ts,
                    m.is_from_me,
                    m.sender_jid,
                    m.sender_name,
                    m.msg_type,
                    m.text,
                    m.caption,
                    m.media_filename,
                    ROW_NUMBER() OVER (
                        PARTITION BY m.chat_jid
                        ORDER BY m.sent_ts DESC, m.id {id_order}
                    ) AS rn
                FROM {m_tbl} m
                WHERE m.msg_type NOT IN (6, 10)
                  AND {visible_sql_fn("m")}
            )
            WHERE rn = 1
            """
        ).fetchall()
        return {str(r["chat_jid"]): dict(r) for r in rows}

    def list_chats(
        self,
        visible_sql_fn: Callable[[str], str],
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
        main_chats: dict[str, dict[str, Any]] = {}
        live_chats: dict[str, dict[str, Any]] = {}
        main_last: dict[str, dict[str, Any]] = {}
        live_last: dict[str, dict[str, Any]] = {}
        live_only_counts = self._live_only_counts_by_chat() if (self.has_main and self.has_live) else {}

        if self.has_main:
            assert self.main_conn is not None
            for r in self.main_conn.execute("SELECT * FROM chats"):
                main_chats[str(r["chat_jid"])] = dict(r)
            main_last = self._latest_visible_by_chat(self.main_conn, "", visible_sql_fn, negate_id=False)

        if self.has_live:
            assert self.overlay_conn is not None
            for r in self.overlay_conn.execute("SELECT * FROM chats"):
                live_chats[str(r["chat_jid"])] = dict(r)
            live_last = self._latest_visible_by_chat(self.overlay_conn, "", visible_sql_fn, negate_id=True)

        all_jids = set(main_chats.keys()) | set(live_chats.keys())
        merged_chats = [
            _merge_chat_row(main_chats.get(j), live_chats.get(j), live_only_counts.get(j, 0))
            for j in all_jids
        ]

        merged_last: dict[str, dict[str, Any]] = {}
        for j in set(main_last.keys()) | set(live_last.keys()):
            a = main_last.get(j)
            b = live_last.get(j)
            if a is None:
                assert b is not None
                merged_last[j] = b
            elif b is None:
                merged_last[j] = a
            else:
                merged_last[j] = a if _sort_key_asc(a) >= _sort_key_asc(b) else b

        return merged_chats, merged_last

    def get_chat(self, chat_jid: str) -> dict[str, Any] | None:
        main_row: dict[str, Any] | None = None
        live_row: dict[str, Any] | None = None
        live_only = 0

        if self.has_main:
            assert self.main_conn is not None
            r = self.main_conn.execute("SELECT * FROM chats WHERE chat_jid = ?", (chat_jid,)).fetchone()
            main_row = dict(r) if r else None
        if self.has_live:
            assert self.overlay_conn is not None
            r = self.overlay_conn.execute("SELECT * FROM chats WHERE chat_jid = ?", (chat_jid,)).fetchone()
            live_row = dict(r) if r else None
        if main_row is None and live_row is None:
            return None
        if self.has_main and self.has_live:
            assert self.main_conn is not None
            live_only = int(
                self.main_conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM live.messages lm
                    LEFT JOIN messages m
                        ON m.chat_jid = lm.chat_jid AND m.stanza_id = lm.stanza_id
                    WHERE lm.chat_jid = ? AND m.id IS NULL
                    """,
                    (chat_jid,),
                ).fetchone()[0]
                or 0
            )
        return _merge_chat_row(main_row, live_row, live_only)

    def _not_in_main_sql(self, alias: str = "m") -> str:
        if not self.has_main:
            return "1=1"
        return (
            f"NOT EXISTS (SELECT 1 FROM messages pm "
            f"WHERE pm.chat_jid = {alias}.chat_jid AND pm.stanza_id = {alias}.stanza_id)"
        )

    def _lookup_anchor(self, chat_jid: str, signed_id: int) -> tuple[int, float | None] | None:
        if signed_id > 0:
            if not self.has_main:
                return None
            assert self.main_conn is not None
            r = self.main_conn.execute(
                "SELECT id, sent_ts FROM messages WHERE chat_jid = ? AND id = ?",
                (chat_jid, signed_id),
            ).fetchone()
            if not r:
                return None
            return int(r["id"]), (float(r["sent_ts"]) if r["sent_ts"] is not None else None)
        if signed_id < 0:
            if not self.has_live:
                return None
            assert self.overlay_conn is not None
            r = self.overlay_conn.execute(
                "SELECT id, sent_ts FROM messages WHERE chat_jid = ? AND id = ?",
                (chat_jid, -signed_id),
            ).fetchone()
            if not r:
                return None
            return -int(r["id"]), (float(r["sent_ts"]) if r["sent_ts"] is not None else None)
        return None

    def _enrich_cross_layer_rows(self, chat_jid: str, rows: list[dict[str, Any]]) -> None:
        if not (self.has_main and self.has_live) or not rows:
            return
        assert self.main_conn is not None
        assert self.overlay_conn is not None

        # Borrow media blob from live overlay when archive message or its quoted
        # parent lacks media_sha256.
        missing_media_stzs = {
            str(r["stanza_id"])
            for r in rows
            if int(r["id"]) > 0 and not r.get("media_sha256") and r.get("stanza_id")
        }
        missing_quote_media_stzs = {
            str(r["quoted_stanza_id"])
            for r in rows
            if r.get("quoted_row_id") is not None
            and not r.get("quoted_media_sha256")
            and r.get("quoted_stanza_id")
        }
        lookup_stzs = sorted(missing_media_stzs | missing_quote_media_stzs)
        if lookup_stzs:
            ph = ",".join("?" for _ in lookup_stzs)
            found = {
                str(r["stanza_id"]): r
                for r in self.overlay_conn.execute(
                    f"""
                    SELECT stanza_id, media_sha256, media_size, media_mime
                    FROM messages
                    WHERE chat_jid = ? AND stanza_id IN ({ph}) AND media_sha256 IS NOT NULL
                    """,
                    (chat_jid, *lookup_stzs),
                ).fetchall()
            }
            for r in rows:
                if int(r["id"]) > 0 and not r.get("media_sha256"):
                    hit = found.get(str(r["stanza_id"]))
                    if hit:
                        r["media_sha256"] = hit["media_sha256"]
                        if r.get("media_size") is None:
                            r["media_size"] = hit["media_size"]
                        if not r.get("media_mime"):
                            r["media_mime"] = hit["media_mime"]
                if (
                    r.get("quoted_row_id") is not None
                    and not r.get("quoted_media_sha256")
                    and r.get("quoted_stanza_id")
                ):
                    q_hit = found.get(str(r["quoted_stanza_id"]))
                    if q_hit:
                        r["quoted_media_sha256"] = q_hit["media_sha256"]

    def _resolve_unresolved_quotes(self, chat_jid: str, rows: list[dict[str, Any]]) -> None:
        if not rows or not (self.has_main or self.has_live):
            return
        pending: list[tuple[dict[str, Any], str, bool]] = []
        for r in rows:
            if r.get("quoted_row_id") is not None:
                continue
            if not (r.get("quoted_stanza_id") or r.get("quoted_preview")):
                continue
            assoc_stz = extract_associated_parent_stanza(r.get("quoted_preview"))
            target_stz = assoc_stz or (str(r["quoted_stanza_id"]) if r.get("quoted_stanza_id") else None)
            if target_stz:
                pending.append((r, target_stz, assoc_stz is not None))
        if not pending:
            return

        def _query_hits(stzs: list[str], *, same_chat: bool) -> dict[str, tuple[int, dict[str, Any]]]:
            ph = ",".join("?" for _ in stzs)
            where = f"chat_jid = ? AND stanza_id IN ({ph})" if same_chat else f"stanza_id IN ({ph})"
            params: tuple[Any, ...] = (chat_jid, *stzs) if same_chat else tuple(stzs)
            found_hits: dict[str, tuple[int, dict[str, Any]]] = {}
            if self.has_live and self.overlay_conn is not None:
                for qr in self.overlay_conn.execute(
                    f"""
                    SELECT -id AS id, stanza_id, sender_name, is_from_me, text, caption,
                           msg_type, media_sha256, media_filename
                    FROM messages
                    WHERE {where}
                    """,
                    params,
                ).fetchall():
                    found_hits[str(qr["stanza_id"])] = (int(qr["id"]), dict(qr))
            if self.has_main and self.main_conn is not None:
                for qr in self.main_conn.execute(
                    f"""
                    SELECT id, stanza_id, sender_name, is_from_me, text, caption,
                           msg_type, media_sha256, media_filename
                    FROM messages
                    WHERE {where}
                    """,
                    params,
                ).fetchall():
                    stz = str(qr["stanza_id"])
                    merged = dict(qr)
                    # Preserve live overlay media_sha256 when archive copy lacks media.
                    prev = found_hits.get(stz)
                    if prev and not merged.get("media_sha256") and prev[1].get("media_sha256"):
                        merged["media_sha256"] = prev[1]["media_sha256"]
                    found_hits[stz] = (int(qr["id"]), merged)
            return found_hits

        unique_targets = sorted({target for _, target, _ in pending})
        hits = _query_hits(unique_targets, same_chat=True)
        still_missing = [s for s in unique_targets if s not in hits]
        if still_missing:
            # Resolve cross-chat "Reply Privately" quotes when absent from this chat.
            hits.update(_query_hits(still_missing, same_chat=False))

        for r, target_stz, used_assoc in pending:
            hit = hits.get(target_stz)
            if not hit:
                continue
            qid, qr = hit
            r["quoted_row_id"] = qid
            r["quoted_resolved_sender"] = qr["sender_name"]
            r["quoted_is_from_me"] = qr["is_from_me"]
            r["quoted_text"] = qr["text"]
            r["quoted_caption"] = qr["caption"]
            r["quoted_msg_type"] = qr["msg_type"]
            r["quoted_media_sha256"] = qr["media_sha256"]
            r["quoted_media_filename"] = qr["media_filename"]
            if used_assoc:
                r["quoted_stanza_id"] = target_stz

    def _query_merged_window(
        self,
        chat_jid: str,
        *,
        limit: int,
        anchor: tuple[int, float | None] | None,
        op: str | None,
        direction: str,
        visible_sql_fn: Callable[[str], str],
    ) -> tuple[list[dict[str, Any]], bool]:
        vis_m = visible_sql_fn("m")
        order = "ASC" if direction == "asc" else "DESC"
        fetch_n = limit + 1
        candidates: list[dict[str, Any]] = []

        if self.has_main:
            assert self.main_conn is not None
            extra_where = ""
            params: list[Any] = [chat_jid]
            if anchor is not None and op is not None:
                pred_sql, pred_params = timeline_predicate(anchor[1], anchor[0], op, alias="m", negate_id=False)
                extra_where = f" AND {pred_sql}"
                params.extend(pred_params)
            params.append(fetch_n)
            m_rows = self.main_conn.execute(
                _msg_base_select("", negate_id=False)
                + f" WHERE m.chat_jid = ? AND {vis_m}{extra_where} ORDER BY m.sent_ts {order}, m.id {order} LIMIT ?",
                params,
            ).fetchall()
            candidates.extend(dict(r) for r in m_rows)

        if self.has_live:
            conn_for_live = self.main_conn if self.has_main else self.overlay_conn
            assert conn_for_live is not None
            prefix = "live." if self.has_main else ""
            not_dup_sql = f" AND {self._not_in_main_sql('m')}" if self.has_main else ""
            extra_where = ""
            params = [chat_jid]
            if anchor is not None and op is not None:
                pred_sql, pred_params = timeline_predicate(anchor[1], anchor[0], op, alias="m", negate_id=True)
                extra_where = f" AND {pred_sql}"
                params.extend(pred_params)
            params.append(fetch_n)
            l_rows = conn_for_live.execute(
                _msg_base_select(prefix, negate_id=True)
                + f" WHERE m.chat_jid = ? AND {vis_m}{not_dup_sql}{extra_where} ORDER BY m.sent_ts {order}, m.id DESC LIMIT ?"
                if direction == "asc"
                else _msg_base_select(prefix, negate_id=True)
                + f" WHERE m.chat_jid = ? AND {vis_m}{not_dup_sql}{extra_where} ORDER BY m.sent_ts DESC, m.id ASC LIMIT ?",
                params,
            ).fetchall()
            candidates.extend(dict(r) for r in l_rows)

        if direction == "asc":
            candidates.sort(key=_sort_key_asc)
        else:
            candidates.sort(key=_sort_key_desc, reverse=True)
        has_more = len(candidates) > limit
        return candidates[:limit], has_more

    def get_messages(
        self,
        chat_jid: str,
        *,
        limit: int,
        before_id: str | None,
        after_id: str | None,
        around_stanza: str | None,
        q: str,
        visible_sql_fn: Callable[[str], str],
        fts_escape_fn: Callable[[str], str],
    ) -> tuple[list[dict[str, Any]], bool, bool] | None:
        vis_m = visible_sql_fn("m")
        has_more_before = False
        has_more_after = False

        if q:
            fts_q = fts_escape_fn(q)
            seen_stz: set[str] = set()
            merged: list[dict[str, Any]] = []
            if self.has_main and fts_q:
                assert self.main_conn is not None
                for r in self.main_conn.execute(
                    _msg_base_select("", negate_id=False)
                    + " JOIN messages_fts f ON f.rowid = m.id "
                    + f" WHERE m.chat_jid = ? AND {vis_m} AND messages_fts MATCH ? "
                    + " ORDER BY m.sent_ts DESC, m.id DESC LIMIT ?",
                    (chat_jid, fts_q, limit),
                ).fetchall():
                    d = dict(r)
                    seen_stz.add(str(d["stanza_id"]))
                    merged.append(d)
            if self.has_live and fts_q:
                assert self.overlay_conn is not None
                for r in self.overlay_conn.execute(
                    _msg_base_select("", negate_id=True)
                    + " JOIN messages_fts f ON f.rowid = m.id "
                    + f" WHERE m.chat_jid = ? AND {vis_m} AND messages_fts MATCH ? "
                    + " ORDER BY m.sent_ts DESC, m.id ASC LIMIT ?",
                    (chat_jid, fts_q, limit),
                ).fetchall():
                    d = dict(r)
                    if str(d["stanza_id"]) not in seen_stz:
                        seen_stz.add(str(d["stanza_id"]))
                        merged.append(d)
            merged.sort(key=_sort_key_desc, reverse=True)
            rows = list(reversed(merged[:limit]))
        elif around_stanza:
            pivot: tuple[int, float | None] | None = None
            if self.has_main:
                assert self.main_conn is not None
                pr = self.main_conn.execute(
                    f"SELECT id, sent_ts FROM messages m WHERE m.chat_jid = ? AND m.stanza_id = ? AND {vis_m}",
                    (chat_jid, around_stanza),
                ).fetchone()
                if pr:
                    pivot = (int(pr["id"]), float(pr["sent_ts"]) if pr["sent_ts"] is not None else None)
            if pivot is None and self.has_live:
                assert self.overlay_conn is not None
                pr = self.overlay_conn.execute(
                    f"SELECT id, sent_ts FROM messages m WHERE m.chat_jid = ? AND m.stanza_id = ? AND {vis_m}",
                    (chat_jid, around_stanza),
                ).fetchone()
                if pr:
                    pivot = (-int(pr["id"]), float(pr["sent_ts"]) if pr["sent_ts"] is not None else None)
            if pivot is None:
                return None
            half = max(10, limit // 2)
            before_rows, has_more_before = self._query_merged_window(
                chat_jid, limit=half, anchor=pivot, op="lte", direction="desc", visible_sql_fn=visible_sql_fn
            )
            after_rows, has_more_after = self._query_merged_window(
                chat_jid, limit=half, anchor=pivot, op="gt", direction="asc", visible_sql_fn=visible_sql_fn
            )
            rows = list(reversed(before_rows)) + after_rows
        elif before_id:
            anchor = self._lookup_anchor(chat_jid, int(before_id))
            if anchor is None:
                rows, has_more_before, has_more_after = [], False, False
            else:
                desc_rows, has_more_before = self._query_merged_window(
                    chat_jid, limit=limit, anchor=anchor, op="lt", direction="desc", visible_sql_fn=visible_sql_fn
                )
                rows = list(reversed(desc_rows))
                has_more_after = True
        elif after_id:
            anchor = self._lookup_anchor(chat_jid, int(after_id))
            if anchor is None:
                rows, has_more_before, has_more_after = [], False, False
            else:
                rows, has_more_after = self._query_merged_window(
                    chat_jid, limit=limit, anchor=anchor, op="gt", direction="asc", visible_sql_fn=visible_sql_fn
                )
                has_more_before = True
        else:
            desc_rows, has_more_before = self._query_merged_window(
                chat_jid, limit=limit, anchor=None, op=None, direction="desc", visible_sql_fn=visible_sql_fn
            )
            rows = list(reversed(desc_rows))

        self._enrich_cross_layer_rows(chat_jid, rows)
        self._resolve_unresolved_quotes(chat_jid, rows)
        return rows, has_more_before, has_more_after

    def get_chat_info_data(
        self,
        chat_jid: str,
        latest_backup_sid: str | None,
        visible_sql_fn: Callable[[str], str],
    ) -> tuple[dict[str, int], list[dict[str, Any]], list[dict[str, Any]]]:
        counts = {
            "media": 0,
            "media_vault": 0,
            "media_backup": 0,
            "media_not_downloaded": 0,
            "links": 0,
            "docs": 0,
            "docs_vault": 0,
            "docs_backup": 0,
            "docs_not_downloaded": 0,
            "starred": 0,
        }
        vis_m = visible_sql_fn("m")
        if self.has_main:
            assert self.main_conn is not None
            cr = self.main_conn.execute(
                f"""
                SELECT
                    SUM(CASE WHEN m.msg_type IN (1, 2, 11) AND (m.media_sha256 IS NOT NULL OR m.media_rel_path IS NOT NULL) THEN 1 ELSE 0 END) AS media,
                    SUM(CASE WHEN m.msg_type IN (1, 2, 11) AND m.media_sha256 IS NOT NULL THEN 1 ELSE 0 END) AS media_vault,
                    SUM(CASE WHEN m.msg_type IN (1, 2, 11) AND bfi.relative_path IS NOT NULL THEN 1 ELSE 0 END) AS media_backup,
                    SUM(CASE WHEN m.msg_type IN (1, 2, 11) AND m.media_sha256 IS NULL AND m.media_rel_path IS NULL THEN 1 ELSE 0 END) AS media_not_downloaded,
                    SUM(CASE WHEN (m.link_title IS NOT NULL OR m.text LIKE '%http://%' OR m.text LIKE '%https://%' OR m.caption LIKE '%http://%' OR m.caption LIKE '%https://%') THEN 1 ELSE 0 END) AS links,
                    SUM(CASE WHEN m.msg_type = 8 AND (m.media_sha256 IS NOT NULL OR m.media_rel_path IS NOT NULL) THEN 1 ELSE 0 END) AS docs,
                    SUM(CASE WHEN m.msg_type = 8 AND m.media_sha256 IS NOT NULL THEN 1 ELSE 0 END) AS docs_vault,
                    SUM(CASE WHEN m.msg_type = 8 AND bfi.relative_path IS NOT NULL THEN 1 ELSE 0 END) AS docs_backup,
                    SUM(CASE WHEN m.msg_type = 8 AND m.media_sha256 IS NULL AND m.media_rel_path IS NULL THEN 1 ELSE 0 END) AS docs_not_downloaded,
                    SUM(CASE WHEN m.is_starred = 1 AND {vis_m} THEN 1 ELSE 0 END) AS starred
                FROM messages m
                LEFT JOIN backup_file_index bfi
                    ON bfi.source_id = ?
                   AND bfi.domain = ?
                   AND bfi.relative_path = m.media_rel_path
                WHERE m.chat_jid = ?
                """,
                (latest_backup_sid, WA_SHARED_DOMAIN, chat_jid),
            ).fetchone()
            for k in counts:
                counts[k] = int(cr[k] or 0)

        if self.has_live:
            conn_l = self.main_conn if self.has_main else self.overlay_conn
            assert conn_l is not None
            tbl = "live.messages" if self.has_main else "messages"
            not_dup = f" AND {self._not_in_main_sql('m')}" if self.has_main else ""
            lr = conn_l.execute(
                f"""
                SELECT
                    SUM(CASE WHEN m.msg_type IN (1, 2, 11) AND (m.media_sha256 IS NOT NULL OR m.media_rel_path IS NOT NULL) THEN 1 ELSE 0 END) AS media,
                    SUM(CASE WHEN m.msg_type IN (1, 2, 11) AND m.media_sha256 IS NOT NULL THEN 1 ELSE 0 END) AS media_vault,
                    SUM(CASE WHEN m.msg_type IN (1, 2, 11) AND m.media_sha256 IS NULL AND m.media_rel_path IS NULL THEN 1 ELSE 0 END) AS media_not_downloaded,
                    SUM(CASE WHEN (m.link_title IS NOT NULL OR m.text LIKE '%http://%' OR m.text LIKE '%https://%' OR m.caption LIKE '%http://%' OR m.caption LIKE '%https://%') THEN 1 ELSE 0 END) AS links,
                    SUM(CASE WHEN m.msg_type = 8 AND (m.media_sha256 IS NOT NULL OR m.media_rel_path IS NOT NULL) THEN 1 ELSE 0 END) AS docs,
                    SUM(CASE WHEN m.msg_type = 8 AND m.media_sha256 IS NOT NULL THEN 1 ELSE 0 END) AS docs_vault,
                    SUM(CASE WHEN m.msg_type = 8 AND m.media_sha256 IS NULL AND m.media_rel_path IS NULL THEN 1 ELSE 0 END) AS docs_not_downloaded,
                    SUM(CASE WHEN m.is_starred = 1 AND {vis_m} THEN 1 ELSE 0 END) AS starred
                FROM {tbl} m
                WHERE m.chat_jid = ?{not_dup}
                """,
                (chat_jid,),
            ).fetchone()
            for k in ("media", "media_vault", "media_not_downloaded", "links", "docs", "docs_vault", "docs_not_downloaded", "starred"):
                counts[k] += int(lr[k] or 0)

        preview_items, _ = self.get_chat_media(chat_jid, "media", 9, 0)
        media_preview = [
            {
                "id": it["id"],
                "stanza_id": it["stanza_id"],
                "msg_type": it["msg_type"],
                "sent_ts": it["sent_ts"],
                "media_sha256": it.get("media_sha256"),
                "media_mime": it.get("media_mime"),
                "media_duration_s": it.get("media_duration_s"),
            }
            for it in preview_items
        ]

        members_map: dict[str, dict[str, Any]] = {}
        if self.has_live:
            assert self.overlay_conn is not None
            for r in self.overlay_conn.execute(
                "SELECT member_jid, display_name, member_tag, is_admin, is_active FROM group_members WHERE chat_jid = ?",
                (chat_jid,),
            ):
                members_map[str(r["member_jid"])] = dict(r)
        if self.has_main:
            assert self.main_conn is not None
            for r in self.main_conn.execute(
                "SELECT member_jid, display_name, member_tag, is_admin, is_active FROM group_members WHERE chat_jid = ?",
                (chat_jid,),
            ):
                members_map[str(r["member_jid"])] = dict(r)

        return counts, media_preview, list(members_map.values())

    def get_chat_media(
        self,
        chat_jid: str,
        tab: str,
        limit: int,
        offset: int,
        *,
        person_uuid: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        if tab == "media":
            where = "m.msg_type IN (1, 2, 11) AND (m.media_sha256 IS NOT NULL OR m.media_rel_path IS NOT NULL)"
            cols = "m.stanza_id, m.msg_type, m.sent_ts, m.sender_jid, m.sender_name, m.is_from_me, m.caption, m.media_sha256, m.media_mime, m.media_size, m.media_duration_s"
        elif tab == "docs":
            where = "m.msg_type = 8 AND (m.media_sha256 IS NOT NULL OR m.media_rel_path IS NOT NULL)"
            cols = "m.stanza_id, m.msg_type, m.sent_ts, m.sender_jid, m.sender_name, m.is_from_me, m.caption, m.media_filename, m.media_sha256, m.media_mime, m.media_size"
        else:
            where = (
                "(m.link_title IS NOT NULL OR m.text LIKE '%http://%' OR m.text LIKE '%https://%' "
                "OR m.caption LIKE '%http://%' OR m.caption LIKE '%https://%')"
            )
            cols = "m.stanza_id, m.sent_ts, m.sender_jid, m.sender_name, m.is_from_me, m.link_title, m.link_summary, m.text, m.caption"

        puuid = (person_uuid or "").strip()
        sha_chunks: list[list[str] | None] = [None]
        if puuid:
            from wa_vault.face_sync import get_person_matched_shas

            matched_shas = sorted(get_person_matched_shas(self.vault_dir, puuid).keys())
            if not matched_shas:
                return [], 0
            sha_chunks = [matched_shas[i : i + 500] for i in range(0, len(matched_shas), 500)]

        total = 0
        items: list[dict[str, Any]] = []
        fetch_n = offset + limit

        for chunk in sha_chunks:
            chunk_where = where
            chunk_params: tuple[Any, ...] = (chat_jid,)
            if chunk is not None:
                ph = ",".join("?" for _ in chunk)
                chunk_where = f"{where} AND m.media_sha256 IN ({ph})"
                chunk_params = (chat_jid, *chunk)

            if self.has_main:
                assert self.main_conn is not None
                total += int(
                    self.main_conn.execute(
                        f"SELECT COUNT(*) FROM messages m WHERE m.chat_jid = ? AND {chunk_where}",
                        chunk_params,
                    ).fetchone()[0]
                    or 0
                )
                items.extend(
                    dict(r)
                    for r in self.main_conn.execute(
                        f"SELECT m.id AS id, {cols} FROM messages m WHERE m.chat_jid = ? AND {chunk_where} "
                        f"ORDER BY m.sent_ts DESC, m.id DESC LIMIT ?",
                        (*chunk_params, fetch_n),
                    ).fetchall()
                )
            if self.has_live:
                conn_l = self.main_conn if self.has_main else self.overlay_conn
                assert conn_l is not None
                tbl = "live.messages" if self.has_main else "messages"
                not_dup = f" AND {self._not_in_main_sql('m')}" if self.has_main else ""
                total += int(
                    conn_l.execute(
                        f"SELECT COUNT(*) FROM {tbl} m WHERE m.chat_jid = ? AND {chunk_where}{not_dup}",
                        chunk_params,
                    ).fetchone()[0]
                    or 0
                )
                items.extend(
                    dict(r)
                    for r in conn_l.execute(
                        f"SELECT -m.id AS id, {cols} FROM {tbl} m WHERE m.chat_jid = ? AND {chunk_where}{not_dup} "
                        f"ORDER BY m.sent_ts DESC, m.id ASC LIMIT ?",
                        (*chunk_params, fetch_n),
                    ).fetchall()
                )

        items.sort(key=_sort_key_desc, reverse=True)
        return items[offset : offset + limit], total

    def get_people_media(
        self,
        person_uuids: Sequence[str],
        *,
        match_mode: str = "all",
        media_type: str = "all",
        chat_jid: str | None = None,
        offset: int = 0,
        limit: int = 60,
        visible_sql_fn: Callable[[str], str] | None = None,
    ) -> dict[str, Any] | None:
        """Return paginated vault photos & videos matched to one or more people across archive + live overlay."""
        from wa_vault.face_sync import get_people_matched_shas, get_synced_people_by_uuids

        uniq = list(dict.fromkeys(str(u or "").strip() for u in person_uuids if str(u or "").strip()))
        if not uniq:
            return None
        mode = "any" if str(match_mode or "").strip().lower() in ("any", "or") else "all"
        eff_media = normalize_people_media_type(media_type)

        people = get_synced_people_by_uuids(self.vault_dir, uniq)
        if len(people) != len(uniq):
            return None

        eff_offset = max(0, int(offset))
        eff_limit = max(1, int(limit))
        matched = get_people_matched_shas(
            self.vault_dir,
            [p["person_uuid"] for p in people],
            match_mode=mode,
        )
        if not matched:
            return {
                "person": people[0],
                "people": people,
                "match_mode": mode,
                "media_type": eff_media,
                "total": 0,
                "offset": eff_offset,
                "limit": eff_limit,
                "items": [],
            }

        shas = sorted(matched.keys())
        eff_chat = (chat_jid or "").strip() or None
        vis_clause = f" AND {visible_sql_fn('m')}" if visible_sql_fn is not None else ""
        chat_clause = " AND m.chat_jid = ?" if eff_chat else ""
        if eff_media == "video":
            media_clause = f" AND {_PEOPLE_VIDEO_SQL}"
        elif eff_media == "photo":
            media_clause = f" AND NOT {_PEOPLE_VIDEO_SQL}"
        else:
            media_clause = ""

        candidates: list[dict[str, Any]] = []
        for idx in range(0, len(shas), 500):
            chunk = shas[idx : idx + 500]
            ph = ",".join("?" for _ in chunk)
            params: list[Any] = list(chunk)
            if eff_chat:
                params.append(eff_chat)

            if self.has_main:
                assert self.main_conn is not None
                candidates.extend(
                    dict(r)
                    for r in self.main_conn.execute(
                        f"""
                        SELECT
                            m.id AS id,
                            m.media_sha256 AS sha256,
                            m.chat_jid,
                            m.stanza_id,
                            m.sent_ts,
                            COALESCE(NULLIF(m.media_mime, ''), b.mime, '') AS mime,
                            m.msg_type,
                            m.caption,
                            COALESCE(b.size, m.media_size, 0) AS size,
                            COALESCE(m.media_duration_s, 0.0) AS duration_s
                        FROM messages m
                        LEFT JOIN media_blobs b ON b.sha256 = m.media_sha256
                        WHERE m.media_sha256 IN ({ph}){chat_clause}{media_clause}{vis_clause}
                        """,
                        params,
                    ).fetchall()
                )
            if self.has_live:
                conn_l = self.main_conn if self.has_main else self.overlay_conn
                assert conn_l is not None
                tbl = "live.messages" if self.has_main else "messages"
                blob_tbl = "live.media_blobs" if self.has_main else "media_blobs"
                not_dup = f" AND {self._not_in_main_sql('m')}" if self.has_main else ""
                candidates.extend(
                    dict(r)
                    for r in conn_l.execute(
                        f"""
                        SELECT
                            -m.id AS id,
                            m.media_sha256 AS sha256,
                            m.chat_jid,
                            m.stanza_id,
                            m.sent_ts,
                            COALESCE(NULLIF(m.media_mime, ''), b.mime, '') AS mime,
                            m.msg_type,
                            m.caption,
                            COALESCE(b.size, m.media_size, 0) AS size,
                            COALESCE(m.media_duration_s, 0.0) AS duration_s
                        FROM {tbl} m
                        LEFT JOIN {blob_tbl} b ON b.sha256 = m.media_sha256
                        WHERE m.media_sha256 IN ({ph}){chat_clause}{media_clause}{vis_clause}{not_dup}
                        """,
                        params,
                    ).fetchall()
                )

        candidates.sort(key=_sort_key_desc, reverse=True)
        deduped: list[dict[str, Any]] = []
        seen_shas: set[str] = set()
        for row in candidates:
            sha = str(row.get("sha256") or "")
            if not sha or sha in seen_shas:
                continue
            seen_shas.add(sha)
            deduped.append(row)

        total = len(deduped)
        page = deduped[eff_offset : eff_offset + eff_limit]
        chat_names = self._lookup_chat_names(str(r["chat_jid"]) for r in page)
        fp_dims: dict[str, tuple[int, int]] = {}
        page_shas = sorted({str(r["sha256"]) for r in page if r.get("sha256")})
        if page_shas and self.has_enrich and self.enrich_conn is not None:
            has_fp = self.enrich_conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'media_visual_fingerprints'"
            ).fetchone()
            if has_fp is not None:
                for idx in range(0, len(page_shas), 500):
                    chunk = page_shas[idx : idx + 500]
                    ph = ",".join("?" for _ in chunk)
                    for fr in self.enrich_conn.execute(
                        f"SELECT sha256, width, height FROM media_visual_fingerprints WHERE sha256 IN ({ph})",
                        chunk,
                    ).fetchall():
                        fp_dims[str(fr["sha256"])] = (int(fr["width"] or 0), int(fr["height"] or 0))
        items: list[dict[str, Any]] = []
        for row in page:
            sha = str(row["sha256"])
            cjid = str(row["chat_jid"])
            meta = matched.get(sha) or {}
            sent_ts = row.get("sent_ts")
            vw, vh = fp_dims.get(sha, (0, 0))
            items.append(
                {
                    "sha256": sha,
                    "chat_jid": cjid,
                    "chat_name": chat_names.get(cjid) or cjid,
                    "stanza_id": str(row.get("stanza_id") or ""),
                    "sent_ts": sent_ts,
                    "ts": sent_ts,
                    "mime": str(row.get("mime") or ""),
                    "msg_type": row.get("msg_type"),
                    "caption": row.get("caption"),
                    "size": int(row.get("size") or 0),
                    "duration_s": float(row.get("duration_s") or 0.0),
                    "width": vw,
                    "height": vh,
                    "score": meta.get("score"),
                    "box": meta.get("box"),
                }
            )
        return {
            "person": people[0],
            "people": people,
            "match_mode": mode,
            "media_type": eff_media,
            "total": total,
            "offset": eff_offset,
            "limit": eff_limit,
            "items": items,
        }

    def get_person_media(
        self,
        person_uuid: str,
        *,
        media_type: str = "all",
        chat_jid: str | None = None,
        offset: int = 0,
        limit: int = 60,
        visible_sql_fn: Callable[[str], str] | None = None,
    ) -> dict[str, Any] | None:
        """Return paginated vault photos & videos matched to person_uuid across archive + live overlay."""
        return self.get_people_media(
            [person_uuid],
            match_mode="all",
            media_type=media_type,
            chat_jid=chat_jid,
            offset=offset,
            limit=limit,
            visible_sql_fn=visible_sql_fn,
        )

    def get_chat_starred(
        self,
        chat_jid: str,
        limit: int,
        offset: int,
        visible_sql_fn: Callable[[str], str],
    ) -> tuple[list[dict[str, Any]], int]:
        vis_m = visible_sql_fn("m")
        total = 0
        items: list[dict[str, Any]] = []
        fetch_n = offset + limit

        if self.has_main:
            assert self.main_conn is not None
            total += int(
                self.main_conn.execute(
                    f"SELECT COUNT(*) FROM messages m WHERE m.chat_jid = ? AND m.is_starred = 1 AND {vis_m}",
                    (chat_jid,),
                ).fetchone()[0]
                or 0
            )
            items.extend(
                dict(r)
                for r in self.main_conn.execute(
                    f"""
                    SELECT m.id AS id, m.stanza_id, m.sent_ts, m.sender_jid, m.sender_name, m.is_from_me,
                           m.msg_type, m.text, m.caption, m.media_filename, m.media_sha256, m.media_mime
                    FROM messages m
                    WHERE m.chat_jid = ? AND m.is_starred = 1 AND {vis_m}
                    ORDER BY m.sent_ts DESC, m.id DESC
                    LIMIT ?
                    """,
                    (chat_jid, fetch_n),
                ).fetchall()
            )
        if self.has_live:
            conn_l = self.main_conn if self.has_main else self.overlay_conn
            assert conn_l is not None
            tbl = "live.messages" if self.has_main else "messages"
            not_dup = f" AND {self._not_in_main_sql('m')}" if self.has_main else ""
            total += int(
                conn_l.execute(
                    f"SELECT COUNT(*) FROM {tbl} m WHERE m.chat_jid = ? AND m.is_starred = 1 AND {vis_m}{not_dup}",
                    (chat_jid,),
                ).fetchone()[0]
                or 0
            )
            items.extend(
                dict(r)
                for r in conn_l.execute(
                    f"""
                    SELECT -m.id AS id, m.stanza_id, m.sent_ts, m.sender_jid, m.sender_name, m.is_from_me,
                           m.msg_type, m.text, m.caption, m.media_filename, m.media_sha256, m.media_mime
                    FROM {tbl} m
                    WHERE m.chat_jid = ? AND m.is_starred = 1 AND {vis_m}{not_dup}
                    ORDER BY m.sent_ts DESC, m.id ASC
                    LIMIT ?
                    """,
                    (chat_jid, fetch_n),
                ).fetchall()
            )

        items.sort(key=_sort_key_desc, reverse=True)
        return items[offset : offset + limit], total

    def search(
        self,
        fts_q: str,
        limit: int,
        visible_sql_fn: Callable[[str], str],
        *,
        raw_query: str | None = None,
    ) -> list[dict[str, Any]]:
        vis_m = visible_sql_fn("m")
        seen: set[tuple[str, str]] = set()
        results: list[dict[str, Any]] = []

        def _append_sha_hits(
            conn: sqlite3.Connection,
            shas: list[str],
            *,
            negate: bool,
            annotate_fn: Callable[[dict[str, Any]], None],
        ) -> None:
            id_expr = "-m.id AS id" if negate else "m.id AS id"
            for idx in range(0, len(shas), 500):
                chunk = shas[idx : idx + 500]
                placeholders = ",".join("?" for _ in chunk)
                for r in conn.execute(
                    f"""
                    SELECT
                        {id_expr},
                        m.chat_jid,
                        c.display_name AS chat_name,
                        c.chat_type AS chat_type,
                        m.stanza_id,
                        m.sent_ts,
                        m.sender_jid,
                        m.sender_name,
                        m.is_from_me,
                        m.text,
                        m.caption,
                        m.media_filename,
                        m.media_sha256
                    FROM messages m
                    JOIN chats c ON c.chat_jid = m.chat_jid
                    WHERE m.media_sha256 IN ({placeholders})
                      AND {vis_m}
                    ORDER BY m.sent_ts DESC
                    LIMIT ?
                    """,
                    (*chunk, limit),
                ).fetchall():
                    d = dict(r)
                    key = (str(d["chat_jid"]), str(d["stanza_id"]))
                    if key in seen:
                        continue
                    seen.add(key)
                    annotate_fn(d)
                    results.append(d)

        if self.has_main:
            assert self.main_conn is not None
            for r in self.main_conn.execute(
                f"""
                SELECT
                    m.id AS id,
                    m.chat_jid,
                    c.display_name AS chat_name,
                    c.chat_type AS chat_type,
                    m.stanza_id,
                    m.sent_ts,
                    m.sender_jid,
                    m.sender_name,
                    m.is_from_me,
                    m.text,
                    m.caption,
                    m.media_filename
                FROM messages_fts f
                JOIN messages m ON m.id = f.rowid
                JOIN chats c ON c.chat_jid = m.chat_jid
                WHERE messages_fts MATCH ?
                  AND {vis_m}
                ORDER BY m.sent_ts DESC
                LIMIT ?
                """,
                (fts_q, limit),
            ).fetchall():
                d = dict(r)
                seen.add((str(d["chat_jid"]), str(d["stanza_id"])))
                results.append(d)

        if self.has_live:
            assert self.overlay_conn is not None
            for r in self.overlay_conn.execute(
                f"""
                SELECT
                    -m.id AS id,
                    m.chat_jid,
                    c.display_name AS chat_name,
                    c.chat_type AS chat_type,
                    m.stanza_id,
                    m.sent_ts,
                    m.sender_jid,
                    m.sender_name,
                    m.is_from_me,
                    m.text,
                    m.caption,
                    m.media_filename
                FROM messages_fts f
                JOIN messages m ON m.id = f.rowid
                JOIN chats c ON c.chat_jid = m.chat_jid
                WHERE messages_fts MATCH ?
                  AND {vis_m}
                ORDER BY m.sent_ts DESC
                LIMIT ?
                """,
                (fts_q, limit),
            ).fetchall():
                d = dict(r)
                key = (str(d["chat_jid"]), str(d["stanza_id"]))
                if key not in seen:
                    seen.add(key)
                    results.append(d)

        if self.has_enrich and self.enrich_conn is not None:
            assert self.enrich_conn is not None
            from wa_vault.enrich import (
                DEFAULT_TASK_ORDER,
                THREAD_TASKS,
                load_face_names_by_sha,
                preferred_engine_rank,
                resolve_face_tokens_in_text,
            )

            task_rank = {t: idx for idx, t in enumerate(DEFAULT_TASK_ORDER)}
            hit_by_sha: dict[str, dict[str, Any]] = {}
            try:
                for er in self.enrich_conn.execute(
                    """
                    SELECT e.sha256, e.task, e.engine, e.text
                    FROM media_enrichments_fts f
                    JOIN media_enrichments e ON e.rowid = f.rowid
                    WHERE media_enrichments_fts MATCH ?
                    LIMIT ?
                    """,
                    (fts_q, max(limit * 10, 200)),
                ).fetchall():
                    sha = str(er["sha256"])
                    task = str(er["task"])
                    engine = str(er["engine"])
                    eng_idx, _ = preferred_engine_rank(task, engine)
                    rank = (
                        task_rank.get(task, len(DEFAULT_TASK_ORDER)),
                        eng_idx,
                        task,
                        engine,
                    )
                    existing = hit_by_sha.get(sha)
                    if existing is None or rank < existing["_rank"]:
                        hit_by_sha[sha] = {
                            "_rank": rank,
                            "task": task,
                            "engine": engine,
                            "text": str(er["text"] or ""),
                        }
            except sqlite3.OperationalError:
                hit_by_sha = {}

            if hit_by_sha:
                shas = list(hit_by_sha.keys())
                hit_face_names = load_face_names_by_sha(self.enrich_conn, shas)

                def _annotate_enrich(d: dict[str, Any]) -> None:
                    sha_key = str(d.get("media_sha256") or "")
                    meta = hit_by_sha.get(sha_key, {})
                    d["match_source"] = meta.get("task")
                    d["match_engine"] = meta.get("engine")
                    snip = resolve_face_tokens_in_text(
                        meta.get("text") or "",
                        hit_face_names.get(sha_key, {}),
                    )
                    d["match_snippet"] = snip[:220] + ("…" if len(snip) > 220 else "")

                if self.has_main:
                    assert self.main_conn is not None
                    _append_sha_hits(self.main_conn, shas, negate=False, annotate_fn=_annotate_enrich)
                if self.has_live:
                    assert self.overlay_conn is not None
                    _append_sha_hits(self.overlay_conn, shas, negate=True, annotate_fn=_annotate_enrich)

            if self._has_thread_enrich():
                thread_task_rank = {t: idx for idx, t in enumerate(THREAD_TASKS)}
                hit_by_thread: dict[tuple[str, str], dict[str, Any]] = {}
                try:
                    for tr in self.enrich_conn.execute(
                        """
                        SELECT e.chat_jid, e.window_key, e.task, e.engine, e.text, e.data_json
                        FROM thread_enrichments_fts f
                        JOIN thread_enrichments e ON e.rowid = f.rowid
                        WHERE thread_enrichments_fts MATCH ?
                        LIMIT ?
                        """,
                        (fts_q, max(limit * 10, 200)),
                    ).fetchall():
                        cjid = str(tr["chat_jid"])
                        wk = str(tr["window_key"])
                        task = str(tr["task"])
                        engine = str(tr["engine"])
                        eng_idx, _ = preferred_engine_rank(task, engine)
                        rank = (
                            thread_task_rank.get(task, len(THREAD_TASKS)),
                            eng_idx,
                            task,
                            engine,
                        )
                        tkey = (cjid, wk)
                        existing = hit_by_thread.get(tkey)
                        if existing is None or rank < existing["_rank"]:
                            hit_by_thread[tkey] = {
                                "_rank": rank,
                                "chat_jid": cjid,
                                "window_key": wk,
                                "task": task,
                                "engine": engine,
                                "text": str(tr["text"] or ""),
                                "data": _parse_json_obj(tr["data_json"]),
                            }
                except sqlite3.OperationalError:
                    hit_by_thread = {}

                if hit_by_thread:
                    thread_hits = list(hit_by_thread.values())
                    chats_meta = self._lookup_chats_meta([h["chat_jid"] for h in thread_hits])
                    stanza_pairs: list[tuple[str, str]] = []
                    for h in thread_hits:
                        stz = _extract_first_stanza_id(h["data"])
                        h["stanza_id"] = stz
                        if stz:
                            stanza_pairs.append((h["chat_jid"], stz))
                    msg_meta = self._lookup_messages_meta(stanza_pairs) if stanza_pairs else {}
                    for h in thread_hits:
                        cjid = h["chat_jid"]
                        cmeta = chats_meta.get(cjid) or {}
                        stz = h["stanza_id"]
                        m_info = msg_meta.get((cjid, stz)) if stz else None
                        snip = h["text"]
                        results.append(
                            {
                                "id": 0,
                                "chat_jid": cjid,
                                "chat_name": (cmeta.get("display_name") or "").strip() or cjid,
                                "chat_type": cmeta.get("chat_type"),
                                "stanza_id": stz,
                                "sent_ts": m_info.get("sent_ts") if m_info else None,
                                "sender_jid": None,
                                "sender_name": "",
                                "is_from_me": 0,
                                "msg_type": None,
                                "text": None,
                                "caption": None,
                                "media_filename": None,
                                "match_source": h["task"],
                                "match_engine": h["engine"],
                                "match_snippet": snip[:220] + ("…" if len(snip) > 220 else ""),
                                "window_key": h["window_key"],
                            }
                        )

        person_query = raw_query if raw_query is not None else " ".join(
            t.strip('"').replace('""', '"') for t in str(fts_q or "").split()
        )
        if person_query.strip():
            from wa_vault.face_sync import (
                DEFAULT_FACE_ENGINE,
                find_shas_by_person_query,
                get_slot_matched_shas,
                split_person_and_text_query,
            )

            person_slots, rem_text = split_person_and_text_query(self.vault_dir, person_query)
            if person_slots and rem_text:
                slot_shas = get_slot_matched_shas(self.vault_dir, person_slots)
                if slot_shas:
                    slot_sha_list = sorted(slot_shas.keys())
                    rem_tokens = [t.strip() for t in rem_text.split() if t.strip()]
                    rem_fts_q = " ".join('"' + t.replace('"', '""') + '"' for t in rem_tokens)
                    if rem_fts_q and self.has_enrich and self.enrich_conn is not None:
                        from wa_vault.enrich import (
                            DEFAULT_TASK_ORDER,
                            load_face_names_by_sha,
                            preferred_engine_rank,
                            resolve_face_tokens_in_text,
                        )

                        combo_task_rank = {t: idx for idx, t in enumerate(DEFAULT_TASK_ORDER)}
                        combo_by_sha: dict[str, dict[str, Any]] = {}
                        try:
                            for idx in range(0, len(slot_sha_list), 500):
                                chunk = slot_sha_list[idx : idx + 500]
                                placeholders = ",".join("?" for _ in chunk)
                                for er in self.enrich_conn.execute(
                                    f"""
                                    SELECT e.sha256, e.task, e.engine, e.text
                                    FROM media_enrichments_fts f
                                    JOIN media_enrichments e ON e.rowid = f.rowid
                                    WHERE media_enrichments_fts MATCH ?
                                      AND e.sha256 IN ({placeholders})
                                    LIMIT ?
                                    """,
                                    (rem_fts_q, *chunk, max(limit * 10, 200)),
                                ).fetchall():
                                    sha = str(er["sha256"])
                                    task = str(er["task"])
                                    engine = str(er["engine"])
                                    eng_idx, _ = preferred_engine_rank(task, engine)
                                    rank = (
                                        combo_task_rank.get(task, len(DEFAULT_TASK_ORDER)),
                                        eng_idx,
                                        task,
                                        engine,
                                    )
                                    existing = combo_by_sha.get(sha)
                                    if existing is None or rank < existing["_rank"]:
                                        combo_by_sha[sha] = {
                                            "_rank": rank,
                                            "task": task,
                                            "engine": engine,
                                            "text": str(er["text"] or ""),
                                        }
                        except sqlite3.OperationalError:
                            combo_by_sha = {}

                        if combo_by_sha:
                            combo_shas = sorted(combo_by_sha.keys())
                            combo_face_names = load_face_names_by_sha(self.enrich_conn, combo_shas)

                            def _annotate_combo_enrich(d: dict[str, Any]) -> None:
                                sha_key = str(d.get("media_sha256") or "")
                                meta = combo_by_sha.get(sha_key, {})
                                d["match_source"] = meta.get("task")
                                d["match_engine"] = meta.get("engine")
                                snip = resolve_face_tokens_in_text(
                                    meta.get("text") or "",
                                    combo_face_names.get(sha_key, {}),
                                )
                                d["match_snippet"] = snip[:220] + ("…" if len(snip) > 220 else "")

                            if self.has_main:
                                assert self.main_conn is not None
                                _append_sha_hits(
                                    self.main_conn,
                                    combo_shas,
                                    negate=False,
                                    annotate_fn=_annotate_combo_enrich,
                                )
                            if self.has_live:
                                assert self.overlay_conn is not None
                                _append_sha_hits(
                                    self.overlay_conn,
                                    combo_shas,
                                    negate=True,
                                    annotate_fn=_annotate_combo_enrich,
                                )

                    if rem_fts_q:
                        def _append_combo_msgs(conn: sqlite3.Connection, *, negate: bool) -> None:
                            id_expr = "-m.id AS id" if negate else "m.id AS id"
                            for idx in range(0, len(slot_sha_list), 500):
                                chunk = slot_sha_list[idx : idx + 500]
                                placeholders = ",".join("?" for _ in chunk)
                                for r in conn.execute(
                                    f"""
                                    SELECT
                                        {id_expr},
                                        m.chat_jid,
                                        c.display_name AS chat_name,
                                        c.chat_type AS chat_type,
                                        m.stanza_id,
                                        m.sent_ts,
                                        m.sender_jid,
                                        m.sender_name,
                                        m.is_from_me,
                                        m.text,
                                        m.caption,
                                        m.media_filename,
                                        m.media_sha256
                                    FROM messages_fts f
                                    JOIN messages m ON m.id = f.rowid
                                    JOIN chats c ON c.chat_jid = m.chat_jid
                                    WHERE messages_fts MATCH ?
                                      AND m.media_sha256 IN ({placeholders})
                                      AND {vis_m}
                                    ORDER BY m.sent_ts DESC
                                    LIMIT ?
                                    """,
                                    (rem_fts_q, *chunk, limit),
                                ).fetchall():
                                    d = dict(r)
                                    key = (str(d["chat_jid"]), str(d["stanza_id"]))
                                    if key in seen:
                                        continue
                                    seen.add(key)
                                    names = slot_shas.get(str(d.get("media_sha256") or ""), [])
                                    d["match_source"] = "faces"
                                    d["match_engine"] = DEFAULT_FACE_ENGINE
                                    d["match_snippet"] = "Person: " + ", ".join(names)
                                    results.append(d)

                        if self.has_main:
                            assert self.main_conn is not None
                            _append_combo_msgs(self.main_conn, negate=False)
                        if self.has_live:
                            assert self.overlay_conn is not None
                            _append_combo_msgs(self.overlay_conn, negate=True)
            elif len(person_slots) >= 2 and not rem_text:
                slot_shas = get_slot_matched_shas(self.vault_dir, person_slots)
                if slot_shas:
                    multi_face_shas = sorted(slot_shas.keys())

                    def _annotate_multi_face(d: dict[str, Any]) -> None:
                        names = slot_shas.get(str(d.get("media_sha256") or ""), [])
                        d["match_source"] = "faces"
                        d["match_engine"] = DEFAULT_FACE_ENGINE
                        d["match_snippet"] = "Person: " + ", ".join(names)

                    if self.has_main:
                        assert self.main_conn is not None
                        _append_sha_hits(
                            self.main_conn,
                            multi_face_shas,
                            negate=False,
                            annotate_fn=_annotate_multi_face,
                        )
                    if self.has_live:
                        assert self.overlay_conn is not None
                        _append_sha_hits(
                            self.overlay_conn,
                            multi_face_shas,
                            negate=True,
                            annotate_fn=_annotate_multi_face,
                        )

            face_hits = find_shas_by_person_query(self.vault_dir, person_query)
            if face_hits:
                face_shas = sorted(face_hits.keys())

                def _annotate_face(d: dict[str, Any]) -> None:
                    names = face_hits.get(str(d.get("media_sha256") or ""), [])
                    d["match_source"] = "faces"
                    d["match_engine"] = DEFAULT_FACE_ENGINE
                    d["match_snippet"] = "Person: " + ", ".join(names)

                if self.has_main:
                    assert self.main_conn is not None
                    _append_sha_hits(self.main_conn, face_shas, negate=False, annotate_fn=_annotate_face)
                if self.has_live:
                    assert self.overlay_conn is not None
                    _append_sha_hits(self.overlay_conn, face_shas, negate=True, annotate_fn=_annotate_face)

        results.sort(key=_sort_key_desc, reverse=True)
        return results[:limit]

    def get_enrichments_for_shas(
        self,
        shas: list[str],
        preferred: dict[str, list[str]] | None = None,
    ) -> dict[str, dict[str, list[dict[str, Any]]]]:
        """Batch-load enrichment rows ordered by preferred engines per task."""
        if not self.has_enrich or self.enrich_conn is None:
            return {}
        uniq = sorted({s for s in shas if s})
        if not uniq:
            return {}
        from wa_vault.enrich import (
            group_enrichments_by_sha,
            load_face_names_by_sha,
            resolve_enrichment_entries,
        )

        rows: list[sqlite3.Row] = []
        for start in range(0, len(uniq), 500):
            chunk = uniq[start : start + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows.extend(
                self.enrich_conn.execute(
                    f"""
                    SELECT sha256, task, engine, lang, text, data_json, elapsed_ms, created_at
                    FROM media_enrichments
                    WHERE sha256 IN ({placeholders})
                    """,
                    chunk,
                ).fetchall()
            )
        grouped = group_enrichments_by_sha(rows, preferred=preferred)
        face_names = load_face_names_by_sha(self.enrich_conn, uniq)
        return resolve_enrichment_entries(grouped, face_names)

    def _has_thread_enrich(self) -> bool:
        if not self.has_enrich or self.enrich_conn is None:
            return False
        from .enrich import has_thread_enrich_table

        return bool(has_thread_enrich_table(self.enrich_conn))

    def _has_chat_profiles(self) -> bool:
        if not self.has_enrich or self.enrich_conn is None:
            return False
        from .enrich import has_chat_profiles_table

        return bool(has_chat_profiles_table(self.enrich_conn))

    def _has_topic_clusters(self) -> bool:
        if not self.has_enrich or self.enrich_conn is None:
            return False
        from .enrich import has_topic_clusters_table

        return bool(has_topic_clusters_table(self.enrich_conn))

    def _has_topic_briefings(self) -> bool:
        if not self.has_enrich or self.enrich_conn is None:
            return False
        try:
            from .enrich import has_topic_briefings_table
        except ImportError:
            return False
        return bool(has_topic_briefings_table(self.enrich_conn))

    def _lookup_chats_meta(self, jids: Iterable[str]) -> dict[str, dict[str, Any]]:
        uniq = sorted({str(j) for j in jids if j})
        if not uniq:
            return {}
        chat_rows: dict[str, dict[str, Any]] = {}
        for idx in range(0, len(uniq), 500):
            chunk = uniq[idx : idx + 500]
            ph = ",".join("?" for _ in chunk)
            if self.has_live and self.overlay_conn is not None:
                for r in self.overlay_conn.execute(
                    f"SELECT chat_jid, chat_type, display_name, last_post_ts, message_count FROM chats WHERE chat_jid IN ({ph})",
                    chunk,
                ).fetchall():
                    d = dict(r)
                    d["message_count"] = int(d.get("message_count") or 0)
                    chat_rows[str(r["chat_jid"])] = d
            if self.has_main and self.main_conn is not None:
                live_only_counts: dict[str, int] = {}
                if self.has_live:
                    for lc in self.main_conn.execute(
                        f"""
                        SELECT lm.chat_jid, COUNT(*)
                        FROM live.messages lm
                        LEFT JOIN messages m
                            ON m.chat_jid = lm.chat_jid AND m.stanza_id = lm.stanza_id
                        WHERE lm.chat_jid IN ({ph}) AND m.id IS NULL
                        GROUP BY lm.chat_jid
                        """,
                        chunk,
                    ).fetchall():
                        live_only_counts[str(lc[0])] = int(lc[1] or 0)
                for r in self.main_conn.execute(
                    f"SELECT chat_jid, chat_type, display_name, last_post_ts, message_count FROM chats WHERE chat_jid IN ({ph})",
                    chunk,
                ).fetchall():
                    jid = str(r["chat_jid"])
                    prev = chat_rows.get(jid)
                    d = dict(r)
                    d["message_count"] = int(d.get("message_count") or 0) + live_only_counts.get(jid, 0)
                    if prev:
                        if not d.get("display_name") and prev.get("display_name"):
                            d["display_name"] = prev["display_name"]
                        prev_ts = prev.get("last_post_ts")
                        cur_ts = d.get("last_post_ts")
                        if prev_ts is not None and (cur_ts is None or float(prev_ts) > float(cur_ts)):
                            d["last_post_ts"] = prev_ts
                    chat_rows[jid] = d
        return chat_rows

    def _resolve_chats_info(self, jids: Iterable[str]) -> dict[str, dict[str, Any]]:
        uniq = sorted({str(j) for j in jids if j})
        if not uniq:
            return {}
        chat_rows = self._lookup_chats_meta(uniq)
        dm_jids = [jid for jid in uniq if (chat_rows.get(jid) or {}).get("chat_type") in (None, "dm")]
        resolver = self.identity_resolver(jids=dm_jids, chat_jids=uniq)
        info: dict[str, dict[str, Any]] = {}
        for jid in uniq:
            row = chat_rows.get(jid)
            if row is None:
                chat_name = resolver.resolve(jid)["display_name"]
                chat_type = None
                last_post_ts = None
                message_count = 0
            else:
                chat_type = row.get("chat_type")
                last_post_ts = row.get("last_post_ts")
                message_count = int(row.get("message_count") or 0)
                if chat_type == "dm":
                    chat_name = resolver.resolve(jid, fallback_name=row.get("display_name"))["display_name"]
                else:
                    chat_name = (row.get("display_name") or "").strip() or jid
            info[jid] = {
                "chat_name": chat_name,
                "chat_type": chat_type,
                "last_post_ts": last_post_ts,
                "message_count": message_count,
            }
        return info

    def _lookup_chat_names(self, jids: Iterable[str]) -> dict[str, str]:
        return {jid: meta["chat_name"] for jid, meta in self._resolve_chats_info(jids).items()}

    def _lookup_messages_meta(
        self,
        pairs: list[tuple[str, str]],
    ) -> dict[tuple[str, str], dict[str, Any]]:
        by_chat: dict[str, set[str]] = {}
        for cjid, stz in pairs:
            if cjid and stz:
                by_chat.setdefault(str(cjid), set()).add(str(stz))
        if not by_chat:
            return {}

        out: dict[tuple[str, str], dict[str, Any]] = {}

        def _query_conn(conn: sqlite3.Connection, *, fill_missing_only: bool) -> None:
            for cjid, stz_set in by_chat.items():
                stzs = sorted(stz_set)
                for idx in range(0, len(stzs), 500):
                    chunk = stzs[idx : idx + 500]
                    ph = ",".join("?" for _ in chunk)
                    for r in conn.execute(
                        f"""
                        SELECT stanza_id, sent_ts, media_sha256, media_mime
                        FROM messages
                        WHERE chat_jid = ? AND stanza_id IN ({ph})
                        """,
                        (cjid, *chunk),
                    ).fetchall():
                        key = (cjid, str(r["stanza_id"]))
                        prev = out.get(key)
                        if prev is None:
                            out[key] = {
                                "sent_ts": r["sent_ts"],
                                "media_sha256": r["media_sha256"],
                                "media_mime": r["media_mime"],
                            }
                        elif fill_missing_only:
                            if prev.get("sent_ts") is None and r["sent_ts"] is not None:
                                prev["sent_ts"] = r["sent_ts"]
                            if not prev.get("media_sha256") and r["media_sha256"]:
                                prev["media_sha256"] = r["media_sha256"]
                                if not prev.get("media_mime") and r["media_mime"]:
                                    prev["media_mime"] = r["media_mime"]

        if self.has_main and self.main_conn is not None:
            _query_conn(self.main_conn, fill_missing_only=False)
        if self.has_live and self.overlay_conn is not None:
            _query_conn(self.overlay_conn, fill_missing_only=True)
        return out

    def get_thread_enrichments(
        self,
        chat_jid: str,
        *,
        task: str | None = None,
        window_key: str | None = None,
        preferred: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        """Return per-chat thread enrichments grouped by window_key (newest first) and task."""
        from wa_vault.enrich import (
            effective_preferred_engines,
            enrichment_tier,
            pick_best_enrichment_row,
        )

        eff_pref = effective_preferred_engines(preferred)
        if not self._has_thread_enrich():
            return {
                "chat_jid": chat_jid,
                "has_enrich": False,
                "preferred": eff_pref,
                "windows": [],
            }
        assert self.enrich_conn is not None

        clauses = ["chat_jid = ?"]
        params: list[Any] = [chat_jid]
        if task:
            clauses.append("task = ?")
            params.append(task)
        if window_key:
            clauses.append("window_key = ?")
            params.append(window_key)

        rows = self.enrich_conn.execute(
            f"""
            SELECT window_key, task, engine, lang, text, data_json, elapsed_ms, created_at,
                   source_max_ts, source_sig
            FROM thread_enrichments
            WHERE {' AND '.join(clauses)}
            """,
            params,
        ).fetchall()

        grouped_rows: dict[str, dict[str, list[sqlite3.Row]]] = {}
        for r in rows:
            grouped_rows.setdefault(str(r["window_key"]), {}).setdefault(str(r["task"]), []).append(r)

        windows_map: dict[str, dict[str, list[dict[str, Any]]]] = {}
        for wk, tasks_rows in grouped_rows.items():
            for t, raw_list in tasks_rows.items():
                remaining = list(raw_list)
                ordered_entries: list[dict[str, Any]] = []
                while remaining:
                    best = pick_best_enrichment_row(remaining, t, eff_pref)
                    if best is None:
                        break
                    remaining = [x for x in remaining if x is not best]
                    eng = str(best["engine"])
                    tier = enrichment_tier(eng)
                    ordered_entries.append(
                        {
                            "engine": eng,
                            "lang": best["lang"],
                            "text": best["text"] or "",
                            "data": _parse_json_obj(best["data_json"]),
                            "elapsed_ms": best["elapsed_ms"],
                            "created_at": best["created_at"],
                            "enrichment_tier": tier,
                            "deep_pending": tier == "fast",
                        }
                    )
                windows_map.setdefault(wk, {})[t] = ordered_entries

        windows = [
            {"window_key": wk, "tasks": windows_map[wk]}
            for wk in sorted(windows_map.keys(), reverse=True)
        ]
        return {
            "chat_jid": chat_jid,
            "has_enrich": True,
            "preferred": eff_pref,
            "windows": windows,
        }

    def list_thread_enrichments(
        self,
        *,
        task: str,
        chat_jid: str | None = None,
        window_key: str | None = None,
        q: str | None = None,
        limit: int = 200,
        preferred: dict[str, list[str]] | None = None,
    ) -> list[dict[str, Any]]:
        """List thread enrichments for one task, deduplicated to the freshest/top-preferred engine per (chat_jid, window_key)."""
        if not self._has_thread_enrich():
            return []
        assert self.enrich_conn is not None
        from wa_vault.enrich import enrichment_tier, pick_best_enrichment_row

        clauses = ["task = ?"]
        params: list[Any] = [task]
        if chat_jid:
            clauses.append("chat_jid = ?")
            params.append(chat_jid)
        if window_key:
            clauses.append("window_key = ?")
            params.append(window_key)

        raw_rows = self.enrich_conn.execute(
            f"""
            SELECT chat_jid, window_key, task, engine, lang, text, data_json, elapsed_ms, created_at,
                   source_max_ts, source_sig
            FROM thread_enrichments
            WHERE {' AND '.join(clauses)}
            """,
            params,
        ).fetchall()

        grouped: dict[tuple[str, str], list[sqlite3.Row]] = {}
        for r in raw_rows:
            grouped.setdefault((str(r["chat_jid"]), str(r["window_key"])), []).append(r)

        q_norm = (q or "").strip().lower()
        selected: list[sqlite3.Row] = []
        for group in grouped.values():
            best = pick_best_enrichment_row(group, task, preferred)
            if best is None:
                continue
            if q_norm and q_norm not in str(best["text"] or "").lower():
                continue
            selected.append(best)

        selected.sort(key=lambda r: str(r["chat_jid"]))
        selected.sort(key=lambda r: str(r["window_key"]), reverse=True)
        if limit > 0:
            selected = selected[:limit]

        chat_names = self._lookup_chat_names([str(r["chat_jid"]) for r in selected])
        out: list[dict[str, Any]] = []
        for r in selected:
            cjid = str(r["chat_jid"])
            eng = str(r["engine"])
            tier = enrichment_tier(eng)
            out.append(
                {
                    "chat_jid": cjid,
                    "chat_name": chat_names.get(cjid, cjid),
                    "window_key": str(r["window_key"]),
                    "task": str(r["task"]),
                    "engine": eng,
                    "lang": r["lang"],
                    "text": r["text"] or "",
                    "data": _parse_json_obj(r["data_json"]),
                    "elapsed_ms": r["elapsed_ms"],
                    "created_at": r["created_at"],
                    "enrichment_tier": tier,
                    "deep_pending": tier == "fast",
                }
            )
        return out

    def list_receipts(
        self,
        *,
        chat_jid: str | None = None,
        topic_id: str | None = None,
        window_key: str | None = None,
        q: str | None = None,
        currency: str | None = None,
        category: str | None = None,
        sort: str = "date_desc",
        limit: int = 200,
        preferred: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        """Flatten receipt thread enrichments with facets, filtering, and message media metadata."""
        if not self._has_thread_enrich():
            return {
                "has_enrich": False,
                "total": 0,
                "chats": [],
                "currencies": [],
                "topics": [],
                "items": [],
            }

        scan_limit = max(limit * 10, 2000) if limit > 0 else 0
        rows = self.list_thread_enrichments(
            task="receipt",
            chat_jid=chat_jid,
            window_key=window_key,
            limit=scan_limit,
            preferred=preferred,
        )

        noise_jids = set() if (chat_jid and chat_jid.strip()) else self._noise_chat_jids(preferred=preferred)
        topics_by_chat, _, _ = self._topics_by_chat_map(preferred=preferred)

        chats_map: dict[str, str] = {}
        currencies_set: set[str] = set()
        flattened: list[dict[str, Any]] = []
        for row in rows:
            cjid = row["chat_jid"]
            if cjid in noise_jids:
                continue
            data = row.get("data")
            if not isinstance(data, dict):
                continue
            receipts = data.get("receipts")
            if not isinstance(receipts, list):
                continue
            cname = row["chat_name"]
            chat_topics = self._dedup_chat_topics(topics_by_chat.get(cjid, ()))
            for rcpt in receipts:
                if not isinstance(rcpt, dict):
                    continue
                item = dict(rcpt)
                item["chat_jid"] = cjid
                item["chat_name"] = cname
                item["window_key"] = row["window_key"]
                item["engine"] = row["engine"]
                item["created_at"] = row["created_at"]
                item["enrichment_tier"] = row["enrichment_tier"]
                item["deep_pending"] = row["deep_pending"]
                item["topics"] = [dict(t) for t in chat_topics]
                chats_map[cjid] = cname
                cur = str(item.get("currency") or "").strip()
                if cur:
                    currencies_set.add(cur)
                flattened.append(item)

        cur_norm = (currency or "").strip().lower()
        cat_norm = (category or "").strip().lower()
        q_norm = (q or "").strip().lower()

        pre_topic_items: list[dict[str, Any]] = []
        for item in flattened:
            if cur_norm and str(item.get("currency") or "").strip().lower() != cur_norm:
                continue
            if cat_norm and str(item.get("category") or "").strip().lower() != cat_norm:
                continue
            if q_norm:
                hay = " ".join(
                    str(item.get(f) or "")
                    for f in ("merchant", "summary", "category", "chat_name", "currency")
                ).lower()
                if q_norm not in hay:
                    continue
            pre_topic_items.append(item)

        topics_facet = self._collect_topic_facets(pre_topic_items)
        filtered = self._filter_items_by_topic(pre_topic_items, topic_id)

        sort_norm = _normalize_sort(sort, ("date_desc", "date_asc"), "date_desc")
        if sort_norm == "date_asc":
            filtered.sort(
                key=lambda it: (
                    0 if str(it.get("date") or it.get("window_key") or "").strip() else 1,
                    str(it.get("date") or it.get("window_key") or ""),
                    str(it.get("window_key") or ""),
                    str(it.get("chat_jid") or ""),
                )
            )
        else:
            filtered.sort(
                key=lambda it: (
                    str(it.get("date") or it.get("window_key") or ""),
                    str(it.get("window_key") or ""),
                    str(it.get("chat_jid") or ""),
                ),
                reverse=True,
            )

        total = len(filtered)
        items = filtered[:limit] if limit > 0 else filtered

        pairs = [
            (str(it["chat_jid"]), str(it.get("stanza_id") or "").strip())
            for it in items
            if it.get("stanza_id") and str(it.get("stanza_id") or "").strip()
        ]
        meta_map = self._lookup_messages_meta(pairs) if pairs else {}
        for it in items:
            stz = str(it.get("stanza_id") or "").strip()
            meta = meta_map.get((str(it["chat_jid"]), stz)) if stz else None
            it["media_sha256"] = meta.get("media_sha256") if meta else None
            it["media_mime"] = meta.get("media_mime") if meta else None
            if meta and meta.get("sent_ts") is not None:
                it["sent_ts"] = meta["sent_ts"]

        chats = [
            {"chat_jid": jid, "chat_name": name}
            for jid, name in sorted(chats_map.items(), key=lambda kv: (kv[1].lower(), kv[0]))
        ]
        return {
            "has_enrich": True,
            "total": total,
            "chats": chats,
            "currencies": sorted(currencies_set),
            "topics": topics_facet,
            "items": items,
        }

    def list_actions(
        self,
        *,
        kind: str | None = None,
        chat_jid: str | None = None,
        topic_id: str | None = None,
        window_key: str | None = None,
        q: str | None = None,
        sort: str = "date_asc",
        limit: int = 200,
        preferred: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        """Flatten action/event/reminder thread enrichments with kind counts and upcoming-first ordering."""
        if not self._has_thread_enrich():
            return {
                "has_enrich": False,
                "total": 0,
                "counts_by_kind": {"event": 0, "task": 0, "reminder": 0},
                "chats": [],
                "topics": [],
                "items": [],
            }

        scan_limit = max(limit * 10, 2000) if limit > 0 else 0
        rows = self.list_thread_enrichments(
            task="actions",
            chat_jid=chat_jid,
            window_key=window_key,
            limit=scan_limit,
            preferred=preferred,
        )

        noise_jids = set() if (chat_jid and chat_jid.strip()) else self._noise_chat_jids(preferred=preferred)
        topics_by_chat, _, _ = self._topics_by_chat_map(preferred=preferred)

        chats_map: dict[str, str] = {}
        q_norm = (q or "").strip().lower()
        pre_topic_items: list[dict[str, Any]] = []
        for row in rows:
            cjid = row["chat_jid"]
            if cjid in noise_jids:
                continue
            data = row.get("data")
            if not isinstance(data, dict):
                continue
            raw_items = data.get("items")
            if not isinstance(raw_items, list):
                continue
            cname = row["chat_name"]
            chat_topics = self._dedup_chat_topics(topics_by_chat.get(cjid, ()))
            for act in raw_items:
                if not isinstance(act, dict):
                    continue
                item = dict(act)
                item["chat_jid"] = cjid
                item["chat_name"] = cname
                item["window_key"] = row["window_key"]
                item["engine"] = row["engine"]
                item["created_at"] = row["created_at"]
                item["enrichment_tier"] = row["enrichment_tier"]
                item["deep_pending"] = row["deep_pending"]
                item["topics"] = [dict(t) for t in chat_topics]
                chats_map[cjid] = cname
                if q_norm:
                    hay = " ".join(
                        str(v)
                        for v in (
                            cname,
                            *(
                                val
                                for val in act.values()
                                if isinstance(val, (str, int, float))
                            ),
                        )
                    ).lower()
                    if q_norm not in hay:
                        continue
                pre_topic_items.append(item)

        topics_facet = self._collect_topic_facets(pre_topic_items)
        pre_kind_items = self._filter_items_by_topic(pre_topic_items, topic_id)

        counts_by_kind: dict[str, int] = {"event": 0, "task": 0, "reminder": 0}
        for item in pre_kind_items:
            k = str(item.get("kind") or "").strip().lower()
            if k:
                counts_by_kind[k] = counts_by_kind.get(k, 0) + 1

        kind_norm = (kind or "").strip().lower()
        if kind_norm:
            filtered = [
                it
                for it in pre_kind_items
                if str(it.get("kind") or "").strip().lower() == kind_norm
            ]
        else:
            filtered = pre_kind_items

        sort_norm = _normalize_sort(sort, ("date_asc", "date_desc"), "date_asc")
        dated = [it for it in filtered if str(it.get("due_or_start") or "").strip()]
        undated = [it for it in filtered if not str(it.get("due_or_start") or "").strip()]
        dated.sort(
            key=lambda it: (
                str(it.get("due_or_start") or "").strip(),
                str(it.get("chat_jid") or ""),
            ),
            reverse=(sort_norm == "date_desc"),
        )
        undated.sort(
            key=lambda it: (
                str(it.get("window_key") or ""),
                str(it.get("chat_jid") or ""),
            ),
            reverse=True,
        )
        ordered = dated + undated

        total = len(ordered)
        items = ordered[:limit] if limit > 0 else ordered
        chats = [
            {"chat_jid": jid, "chat_name": name}
            for jid, name in sorted(chats_map.items(), key=lambda kv: (kv[1].lower(), kv[0]))
        ]
        return {
            "has_enrich": True,
            "total": total,
            "counts_by_kind": counts_by_kind,
            "chats": chats,
            "topics": topics_facet,
            "items": items,
        }

    def list_minutes(
        self,
        *,
        chat_jid: str | None = None,
        window_key: str | None = None,
        q: str | None = None,
        limit: int = 100,
        preferred: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        """List meeting/conversation minutes windows sorted newest window_key first."""
        if not self._has_thread_enrich():
            return {"has_enrich": False, "total": 0, "items": []}

        scan_limit = max(limit * 10, 2000) if limit > 0 else 0
        rows = self.list_thread_enrichments(
            task="minutes",
            chat_jid=chat_jid,
            window_key=window_key,
            limit=scan_limit,
            preferred=preferred,
        )
        q_norm = (q or "").strip().lower()
        filtered: list[dict[str, Any]] = []
        for r in rows:
            if q_norm:
                hay = f"{r.get('chat_name') or ''} {r.get('text') or ''}".lower()
                if q_norm not in hay:
                    continue
            filtered.append(
                {
                    "chat_jid": r["chat_jid"],
                    "chat_name": r["chat_name"],
                    "window_key": r["window_key"],
                    "engine": r["engine"],
                    "created_at": r["created_at"],
                    "enrichment_tier": r["enrichment_tier"],
                    "deep_pending": r["deep_pending"],
                    "text": r["text"],
                    "data": r["data"],
                }
            )
        total = len(filtered)
        items = filtered[:limit] if limit > 0 else filtered
        return {"has_enrich": True, "total": total, "items": items}

    def _pick_best_chat_profiles(
        self,
        *,
        engine: str | None = None,
        preferred: dict[str, list[str]] | None = None,
    ) -> dict[str, sqlite3.Row]:
        assert self.enrich_conn is not None
        from .enrich import effective_preferred_engines, pick_best_enrichment_row

        eff_pref = effective_preferred_engines(preferred)
        eng_filter = (engine or "").strip()
        if eng_filter:
            rows = self.enrich_conn.execute(
                """
                SELECT chat_jid, engine, category, relevance, summary,
                       entities_json, data_json, elapsed_ms, created_at,
                       source_max_ts, source_sig
                FROM chat_profiles
                WHERE engine = ?
                """,
                (eng_filter,),
            ).fetchall()
            return {str(r["chat_jid"]): r for r in rows}

        rows = self.enrich_conn.execute(
            """
            SELECT chat_jid, engine, category, relevance, summary,
                   entities_json, data_json, elapsed_ms, created_at,
                   source_max_ts, source_sig
            FROM chat_profiles
            """
        ).fetchall()
        grouped: dict[str, list[sqlite3.Row]] = {}
        for r in rows:
            grouped.setdefault(str(r["chat_jid"]), []).append(r)
        return {
            cjid: best
            for cjid, group in grouped.items()
            if (best := pick_best_enrichment_row(group, "profile_chat", eff_pref)) is not None
        }

    def _pick_cluster_engine(
        self,
        *,
        engine: str | None = None,
        preferred: dict[str, list[str]] | None = None,
    ) -> str | None:
        assert self.enrich_conn is not None
        eng_filter = (engine or "").strip()
        if eng_filter:
            return eng_filter
        from .enrich import effective_preferred_engines, preferred_engine_rank

        eff_pref = effective_preferred_engines(preferred)
        engines = [
            str(r[0])
            for r in self.enrich_conn.execute("SELECT DISTINCT engine FROM topic_clusters").fetchall()
            if r[0]
        ]
        if not engines:
            return None
        engines.sort(key=lambda e: preferred_engine_rank("cluster_topics", e, eff_pref))
        return engines[0]

    def _noise_chat_jids(
        self,
        *,
        preferred: dict[str, list[str]] | None = None,
    ) -> set[str]:
        """Return chat JIDs whose best Stage 1 profile has relevance == 'noise'."""
        if not self._has_chat_profiles():
            return set()
        best = self._pick_best_chat_profiles(preferred=preferred)
        return {
            cjid
            for cjid, r in best.items()
            if str(r["relevance"] or "").strip().lower() == "noise"
        }

    def _topics_by_chat_map(
        self,
        *,
        engine: str | None = None,
        preferred: dict[str, list[str]] | None = None,
    ) -> tuple[dict[str, list[dict[str, Any]]], dict[str, dict[str, Any]], str | None]:
        """Build read-time topic join maps: (topics_by_chat, topics_meta, cluster_engine)."""
        if not self._has_topic_clusters() or self.enrich_conn is None:
            return ({}, {}, None)
        cluster_engine = self._pick_cluster_engine(engine=engine, preferred=preferred)
        if not cluster_engine:
            return ({}, {}, None)

        topics_meta: dict[str, dict[str, Any]] = {}
        for tr in self.enrich_conn.execute(
            """
            SELECT topic_id, name, kind
            FROM topic_clusters
            WHERE engine = ?
            ORDER BY name COLLATE NOCASE ASC, topic_id ASC
            """,
            (cluster_engine,),
        ).fetchall():
            tid = str(tr["topic_id"])
            topics_meta[tid] = {
                "topic_id": tid,
                "name": str(tr["name"] or ""),
                "kind": str(tr["kind"] or ""),
            }

        topics_by_chat: dict[str, list[dict[str, Any]]] = {}
        for tc in self.enrich_conn.execute(
            """
            SELECT tc.chat_jid, tc.topic_id, t.name, t.kind, tc.role
            FROM topic_chats tc
            JOIN topic_clusters t
              ON t.topic_id = tc.topic_id AND t.engine = tc.engine
            WHERE tc.engine = ?
            ORDER BY t.name COLLATE NOCASE ASC, tc.topic_id ASC
            """,
            (cluster_engine,),
        ).fetchall():
            topics_by_chat.setdefault(str(tc["chat_jid"]), []).append(
                {
                    "topic_id": str(tc["topic_id"]),
                    "name": str(tc["name"] or ""),
                    "kind": str(tc["kind"] or ""),
                    "role": tc["role"],
                }
            )
        return (topics_by_chat, topics_meta, cluster_engine)

    @staticmethod
    def _dedup_chat_topics(raw_topics: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        seen: set[str] = set()
        out: list[dict[str, Any]] = []
        for t in raw_topics:
            tid = str(t.get("topic_id") or "")
            if not tid or tid in seen:
                continue
            seen.add(tid)
            out.append(
                {
                    "topic_id": tid,
                    "name": str(t.get("name") or ""),
                    "kind": str(t.get("kind") or ""),
                }
            )
        return out

    @staticmethod
    def _collect_topic_facets(items: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        counts: dict[str, int] = {}
        meta: dict[str, dict[str, str]] = {}
        for it in items:
            seen: set[str] = set()
            for t in it.get("topics") or ():
                tid = str(t.get("topic_id") or "")
                if not tid or tid in seen:
                    continue
                seen.add(tid)
                counts[tid] = counts.get(tid, 0) + 1
                if tid not in meta:
                    meta[tid] = {
                        "topic_id": tid,
                        "name": str(t.get("name") or ""),
                        "kind": str(t.get("kind") or ""),
                    }
        facets = [
            {
                "topic_id": tid,
                "name": meta[tid]["name"],
                "kind": meta[tid]["kind"],
                "count": cnt,
            }
            for tid, cnt in counts.items()
        ]
        facets.sort(key=lambda f: (-f["count"], f["name"].lower(), f["topic_id"]))
        return facets

    @staticmethod
    def _filter_items_by_topic(
        items: list[dict[str, Any]],
        topic_id: str | None,
    ) -> list[dict[str, Any]]:
        tid_norm = (topic_id or "").strip()
        if not tid_norm:
            return items
        return [
            it
            for it in items
            if any(t.get("topic_id") == tid_norm for t in (it.get("topics") or ()))
        ]

    @staticmethod
    def _walk_briefing_refs(node: Any, fn: Callable[[dict[str, Any]], None]) -> None:
        if isinstance(node, dict):
            if node.get("chat_jid"):
                fn(node)
            for v in node.values():
                if isinstance(v, (dict, list)):
                    LayeredVaultReader._walk_briefing_refs(v, fn)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    LayeredVaultReader._walk_briefing_refs(item, fn)

    def _build_topic_chats_list(
        self,
        tc_rows: Iterable[sqlite3.Row],
        chats_info: dict[str, dict[str, Any]],
        profiles_by_chat: dict[str, sqlite3.Row],
    ) -> dict[str, list[dict[str, Any]]]:
        chats_by_topic: dict[str, list[dict[str, Any]]] = {}
        for tc in tc_rows:
            tid = str(tc["topic_id"])
            cjid = str(tc["chat_jid"])
            cinfo = chats_info.get(cjid) or {
                "chat_name": cjid,
                "chat_type": None,
                "last_post_ts": None,
                "message_count": 0,
            }
            prof = profiles_by_chat.get(cjid)
            chats_by_topic.setdefault(tid, []).append(
                {
                    "chat_jid": cjid,
                    "chat_name": cinfo["chat_name"],
                    "chat_type": cinfo["chat_type"],
                    "last_post_ts": cinfo["last_post_ts"],
                    "category": str(prof["category"] or "").strip() if prof else None,
                    "relevance": str(prof["relevance"] or "").strip().lower() if prof else None,
                    "summary": str(prof["summary"] or "") if prof else None,
                    "role": tc["role"],
                    "confidence": tc["confidence"],
                }
            )
        for linked_chats in chats_by_topic.values():
            linked_chats.sort(
                key=lambda c: (
                    0 if c["last_post_ts"] is not None else 1,
                    -float(c["last_post_ts"]) if c["last_post_ts"] is not None else 0.0,
                    c["chat_name"].lower(),
                    c["chat_jid"],
                )
            )
        return chats_by_topic

    def list_chat_profiles(
        self,
        *,
        engine: str | None = None,
        relevance: str | None = None,
        category: str | None = None,
        q: str | None = None,
        sort: str = "default",
        limit: int = 300,
        preferred: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        """List Stage 1 per-chat profiles with resolved chat metadata, topic links, and facet counts."""
        from .enrich import PROFILE_RELEVANCES, enrichment_tier

        empty_rel_counts = {rel: 0 for rel in PROFILE_RELEVANCES}
        if not self._has_chat_profiles():
            return {
                "has_enrich": False,
                "total": 0,
                "counts_by_relevance": empty_rel_counts,
                "counts_by_category": {},
                "items": [],
            }
        assert self.enrich_conn is not None

        best_rows = self._pick_best_chat_profiles(engine=engine, preferred=preferred)
        chats_info = self._resolve_chats_info(best_rows.keys())
        topics_by_chat, _, _ = self._topics_by_chat_map(preferred=preferred)

        q_norm = (q or "").strip().lower()
        pre_facet_items: list[dict[str, Any]] = []
        for cjid, r in best_rows.items():
            cinfo = chats_info.get(cjid) or {
                "chat_name": cjid,
                "chat_type": None,
                "last_post_ts": None,
                "message_count": 0,
            }
            entities_raw = _parse_json_obj(r["entities_json"])
            entities = entities_raw if isinstance(entities_raw, list) else []
            data_raw = _parse_json_obj(r["data_json"])
            data = data_raw if isinstance(data_raw, dict) else {}
            extract_hints = data.get("extract_hints")
            if extract_hints is None:
                extract_hints = []
            rationale = str(data.get("rationale") or "")
            structural_stats = data.get("structural_stats")
            if not isinstance(structural_stats, dict):
                structural_stats = {}

            cat_val = str(r["category"] or "").strip()
            rel_val = str(r["relevance"] or "").strip().lower()
            summary_val = str(r["summary"] or "")

            if q_norm:
                hay = " ".join(
                    [
                        cinfo["chat_name"],
                        summary_val,
                        " ".join(str(e) for e in entities),
                        cat_val,
                        rationale,
                    ]
                ).lower()
                if q_norm not in hay:
                    continue

            pre_facet_items.append(
                {
                    "chat_jid": cjid,
                    "chat_name": cinfo["chat_name"],
                    "chat_type": cinfo["chat_type"],
                    "last_post_ts": cinfo["last_post_ts"],
                    "message_count": cinfo["message_count"],
                    "engine": str(r["engine"]),
                    "enrichment_tier": enrichment_tier(str(r["engine"])),
                    "deep_pending": enrichment_tier(str(r["engine"])) == "fast",
                    "category": cat_val,
                    "relevance": rel_val,
                    "summary": summary_val,
                    "entities": entities,
                    "extract_hints": extract_hints,
                    "rationale": rationale,
                    "structural_stats": structural_stats,
                    "topics": topics_by_chat.get(cjid, []),
                    "elapsed_ms": r["elapsed_ms"],
                    "created_at": r["created_at"],
                }
            )

        counts_by_relevance = dict(empty_rel_counts)
        raw_cat_counts: dict[str, int] = {}
        for item in pre_facet_items:
            rel_k = item["relevance"]
            if rel_k:
                counts_by_relevance[rel_k] = counts_by_relevance.get(rel_k, 0) + 1
            cat_k = item["category"]
            if cat_k:
                raw_cat_counts[cat_k] = raw_cat_counts.get(cat_k, 0) + 1
        counts_by_category = dict(
            sorted(raw_cat_counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
        )

        rel_norm = (relevance or "").strip().lower()
        cat_norm = (category or "").strip().lower()
        filtered = [
            it
            for it in pre_facet_items
            if (not rel_norm or it["relevance"] == rel_norm)
            and (not cat_norm or it["category"].lower() == cat_norm)
        ]

        sort_norm = _normalize_sort(sort, ("default", "date_desc", "date_asc"), "default")
        rel_rank = {rel: idx for idx, rel in enumerate(PROFILE_RELEVANCES)}
        if sort_norm == "default":
            filtered.sort(
                key=lambda it: (
                    rel_rank.get(it["relevance"], len(PROFILE_RELEVANCES)),
                    *_last_post_ts_key(it["last_post_ts"]),
                    it["chat_name"].lower(),
                    it["chat_jid"],
                )
            )
        else:
            filtered.sort(
                key=lambda it: (
                    *_last_post_ts_key(it["last_post_ts"], asc=(sort_norm == "date_asc")),
                    it["chat_name"].lower(),
                    it["chat_jid"],
                )
            )

        total = len(filtered)
        items = filtered[:limit] if limit > 0 else filtered
        return {
            "has_enrich": True,
            "total": total,
            "counts_by_relevance": counts_by_relevance,
            "counts_by_category": counts_by_category,
            "items": items,
        }

    def list_topics(
        self,
        *,
        engine: str | None = None,
        kind: str | None = None,
        q: str | None = None,
        sort: str = "default",
        limit: int = 200,
        preferred: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        """List Stage 2 cross-chat topic clusters enriched with chat metadata and Stage 1 profiles."""
        if not self._has_topic_clusters():
            return {
                "has_enrich": False,
                "total": 0,
                "multi_chat_count": 0,
                "linked_chats_count": 0,
                "profiled_chats_count": 0,
                "counts_by_kind": {},
                "items": [],
            }
        assert self.enrich_conn is not None

        has_profiles = self._has_chat_profiles()
        profiles_by_chat: dict[str, sqlite3.Row] = (
            self._pick_best_chat_profiles(preferred=preferred) if has_profiles else {}
        )
        profiled_chats_count = len(profiles_by_chat)

        chosen_engine = self._pick_cluster_engine(engine=engine, preferred=preferred)
        if not chosen_engine:
            return {
                "has_enrich": True,
                "total": 0,
                "multi_chat_count": 0,
                "linked_chats_count": 0,
                "profiled_chats_count": profiled_chats_count,
                "counts_by_kind": {},
                "items": [],
            }

        topic_rows = self.enrich_conn.execute(
            """
            SELECT topic_id, engine, name, kind, summary, entities_json, data_json, elapsed_ms, created_at
            FROM topic_clusters
            WHERE engine = ?
            """,
            (chosen_engine,),
        ).fetchall()
        tc_rows = self.enrich_conn.execute(
            """
            SELECT topic_id, engine, chat_jid, role, confidence
            FROM topic_chats
            WHERE engine = ?
            """,
            (chosen_engine,),
        ).fetchall()

        chats_info = self._resolve_chats_info(str(r["chat_jid"]) for r in tc_rows)
        chats_by_topic = self._build_topic_chats_list(tc_rows, chats_info, profiles_by_chat)

        briefing_counts: dict[str, int] = {}
        if self._has_topic_briefings():
            for br in self.enrich_conn.execute(
                """
                SELECT topic_id, COUNT(DISTINCT window_key) AS cnt
                FROM topic_briefings
                GROUP BY topic_id
                """
            ).fetchall():
                briefing_counts[str(br["topic_id"])] = int(br["cnt"] or 0)

        q_norm = (q or "").strip().lower()
        pre_kind_items: list[dict[str, Any]] = []
        for tr in topic_rows:
            tid = str(tr["topic_id"])
            name_val = str(tr["name"] or "")
            kind_val = str(tr["kind"] or "").strip()
            summary_val = str(tr["summary"] or "")
            entities_raw = _parse_json_obj(tr["entities_json"])
            entities = entities_raw if isinstance(entities_raw, list) else []
            data_raw = _parse_json_obj(tr["data_json"])
            data = data_raw if isinstance(data_raw, dict) else {}
            rationale = str(data.get("rationale") or "")

            linked_chats = list(chats_by_topic.get(tid, []))
            max_ts: float | None = None
            for c in linked_chats:
                ts = c.get("last_post_ts")
                if ts is not None and (max_ts is None or float(ts) > max_ts):
                    max_ts = float(ts)

            if q_norm:
                hay = " ".join(
                    [
                        name_val,
                        summary_val,
                        " ".join(str(e) for e in entities),
                        rationale,
                        " ".join(c["chat_name"] for c in linked_chats),
                    ]
                ).lower()
                if q_norm not in hay:
                    continue

            pre_kind_items.append(
                {
                    "topic_id": tid,
                    "engine": str(tr["engine"]),
                    "name": name_val,
                    "kind": kind_val,
                    "summary": summary_val,
                    "entities": entities,
                    "rationale": rationale,
                    "chats": linked_chats,
                    "last_post_ts": max_ts,
                    "briefing_count": briefing_counts.get(tid, 0),
                    "elapsed_ms": tr["elapsed_ms"],
                    "created_at": tr["created_at"],
                }
            )

        raw_kind_counts: dict[str, int] = {}
        multi_chat_count = 0
        linked_jids: set[str] = set()
        for item in pre_kind_items:
            k_val = item["kind"]
            if k_val:
                raw_kind_counts[k_val] = raw_kind_counts.get(k_val, 0) + 1
            if len(item["chats"]) >= 2:
                multi_chat_count += 1
            for c in item["chats"]:
                linked_jids.add(c["chat_jid"])
        counts_by_kind = dict(
            sorted(raw_kind_counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
        )

        kind_norm = (kind or "").strip().lower()
        filtered = (
            [it for it in pre_kind_items if it["kind"].lower() == kind_norm]
            if kind_norm
            else pre_kind_items
        )

        sort_norm = _normalize_sort(sort, ("default", "date_desc", "date_asc"), "default")
        if sort_norm == "default":
            filtered.sort(
                key=lambda it: (
                    0 if len(it["chats"]) >= 2 else 1,
                    *_last_post_ts_key(it["last_post_ts"]),
                    it["name"].lower(),
                    it["topic_id"],
                )
            )
        else:
            filtered.sort(
                key=lambda it: (
                    *_last_post_ts_key(it["last_post_ts"], asc=(sort_norm == "date_asc")),
                    it["name"].lower(),
                    it["topic_id"],
                )
            )

        total = len(filtered)
        items = filtered[:limit] if limit > 0 else filtered
        return {
            "has_enrich": True,
            "total": total,
            "multi_chat_count": multi_chat_count,
            "linked_chats_count": len(linked_jids),
            "profiled_chats_count": profiled_chats_count,
            "counts_by_kind": counts_by_kind,
            "items": items,
        }

    def get_topic_detail(
        self,
        topic_id: str,
        *,
        engine: str | None = None,
        preferred: dict[str, list[str]] | None = None,
    ) -> dict[str, Any] | None:
        """Return full detail for one Stage 2 topic: cluster metadata, linked chats, briefings, actions, and receipts."""
        tid = (topic_id or "").strip()
        if not tid or not self._has_topic_clusters() or self.enrich_conn is None:
            return None

        chosen_engine = self._pick_cluster_engine(engine=engine, preferred=preferred)
        if not chosen_engine:
            return None

        tr = self.enrich_conn.execute(
            """
            SELECT topic_id, engine, name, kind, summary, entities_json, data_json, elapsed_ms, created_at
            FROM topic_clusters
            WHERE topic_id = ? AND engine = ?
            """,
            (tid, chosen_engine),
        ).fetchone()
        if tr is None:
            return None

        tc_rows = self.enrich_conn.execute(
            """
            SELECT topic_id, engine, chat_jid, role, confidence
            FROM topic_chats
            WHERE topic_id = ? AND engine = ?
            """,
            (tid, chosen_engine),
        ).fetchall()

        chats_info = self._resolve_chats_info(str(r["chat_jid"]) for r in tc_rows)
        profiles_by_chat: dict[str, sqlite3.Row] = (
            self._pick_best_chat_profiles(preferred=preferred)
            if self._has_chat_profiles()
            else {}
        )
        chats_by_topic = self._build_topic_chats_list(tc_rows, chats_info, profiles_by_chat)
        linked_chats = list(chats_by_topic.get(tid, []))

        max_ts: float | None = None
        for c in linked_chats:
            ts = c.get("last_post_ts")
            if ts is not None and (max_ts is None or float(ts) > max_ts):
                max_ts = float(ts)

        entities_raw = _parse_json_obj(tr["entities_json"])
        entities = entities_raw if isinstance(entities_raw, list) else []
        data_raw = _parse_json_obj(tr["data_json"])
        data = data_raw if isinstance(data_raw, dict) else {}

        briefings: list[dict[str, Any]] = []
        if self._has_topic_briefings():
            from .enrich import enrichment_tier, pick_best_enrichment_row

            b_rows = self.enrich_conn.execute(
                """
                SELECT topic_id, window_key, engine, lang, text, data_json, elapsed_ms, created_at,
                       source_max_ts, source_sig
                FROM topic_briefings
                WHERE topic_id = ?
                """,
                (tid,),
            ).fetchall()
            by_window: dict[str, list[sqlite3.Row]] = {}
            for br in b_rows:
                by_window.setdefault(str(br["window_key"]), []).append(br)

            ref_jids: set[str] = set()
            for wk in sorted(by_window.keys(), reverse=True):
                br = pick_best_enrichment_row(by_window[wk], "topic_briefing", preferred)
                if br is None:
                    continue
                bdata_raw = _parse_json_obj(br["data_json"])
                bdata = bdata_raw if isinstance(bdata_raw, dict) else {}
                for sec in ("key_updates", "decisions", "open_questions"):
                    self._walk_briefing_refs(
                        bdata.get(sec),
                        lambda ref: ref_jids.add(str(ref["chat_jid"]).strip()),
                    )
                eng = str(br["engine"])
                tier = enrichment_tier(eng)
                briefings.append(
                    {
                        "topic_id": str(br["topic_id"]),
                        "window_key": wk,
                        "engine": eng,
                        "enrichment_tier": tier,
                        "deep_pending": tier == "fast",
                        "lang": br["lang"],
                        "text": br["text"] or "",
                        "data": bdata,
                        "elapsed_ms": br["elapsed_ms"],
                        "created_at": br["created_at"],
                    }
                )

            missing_jids = {j for j in ref_jids if j and j not in chats_info}
            if missing_jids:
                chats_info.update(self._resolve_chats_info(missing_jids))

            for b in briefings:
                bdata = b["data"]
                for sec in ("key_updates", "decisions", "open_questions"):
                    self._walk_briefing_refs(
                        bdata.get(sec),
                        lambda ref: ref.__setitem__(
                            "chat_name",
                            (chats_info.get(str(ref["chat_jid"]).strip()) or {}).get("chat_name")
                            or str(ref["chat_jid"]).strip(),
                        ),
                    )

        topic_obj = {
            "topic_id": tid,
            "engine": str(tr["engine"]),
            "name": str(tr["name"] or ""),
            "kind": str(tr["kind"] or "").strip(),
            "summary": str(tr["summary"] or ""),
            "entities": entities,
            "rationale": str(data.get("rationale") or ""),
            "chats": linked_chats,
            "last_post_ts": max_ts,
            "briefing_count": len(briefings),
            "elapsed_ms": tr["elapsed_ms"],
            "created_at": tr["created_at"],
        }

        actions = self.list_actions(topic_id=tid, limit=200, preferred=preferred)
        receipts = self.list_receipts(topic_id=tid, limit=200, preferred=preferred)
        return {
            "topic": topic_obj,
            "briefings": briefings,
            "actions": actions,
            "receipts": receipts,
        }

    def find_media_blob(self, sha256: str) -> tuple[dict[str, Any], Path, Path] | None:
        """Return (blob_row, file_path, cache_base_dir) checking archive first then live overlay."""
        if self.has_main:
            assert self.main_conn is not None
            b = self.main_conn.execute(
                "SELECT sha256, ext, mime, rel_disk_path FROM media_blobs WHERE sha256 = ?",
                (sha256,),
            ).fetchone()
            if b:
                return dict(b), self.vault_dir / "media" / b["rel_disk_path"], self.vault_dir
        if self.has_live:
            assert self.overlay_conn is not None
            b = self.overlay_conn.execute(
                "SELECT sha256, ext, mime, rel_disk_path FROM media_blobs WHERE sha256 = ?",
                (sha256,),
            ).fetchone()
            if b:
                return dict(b), self.overlay_dir / "media" / b["rel_disk_path"], self.overlay_dir
        return None
