# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Local-only multi-engine media enrichment store (enrich.sqlite) and adapter runner."""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wa_vault.crypto import chmod_private
from wa_vault.identity import UNRESOLVED_LID_LABEL
from wa_vault.layered import LayeredVaultReader, has_any_layer, resolve_overlay_dir
from wa_vault.schema import connect_vault

ENRICH_DB_NAME = "enrich.sqlite"

THREAD_TASKS: tuple[str, ...] = ("minutes", "actions", "receipt")
THREAD_ENGINE_ID = "apple-fm-26"
DEFAULT_THREAD_ENGINE_ORDER: tuple[str, ...] = (THREAD_ENGINE_ID,)
DEFAULT_THREAD_MAX_CHARS = 5500
DEFAULT_THREAD_MAX_TOKENS = 2000
THREAD_TASKS_BY_ENGINE: dict[str, tuple[str, ...]] = {
    THREAD_ENGINE_ID: THREAD_TASKS,
}
_MEDIA_CONTEXT_TASKS: tuple[str, ...] = ("ocr", "transcript", "describe", "action")
_RECEIPT_HINT_RE = re.compile(
    r"(\d|[$€£¥]|HK\$|USD|RMB|CNY|total|receipt|invoice|paid|payment|收據|發票|總計|合計|付款)",
    re.IGNORECASE,
)

# Single owner of default engine order per task (no is_primary column in DB).
DEFAULT_PREFERRED_ENGINES: dict[str, list[str]] = {
    "ocr": ["apple-vision-26"],
    "labels": ["apple-vision-26"],
    "transcript": [
        "apple-dictation:zh_HK",
        "whisper-v3-turbo:auto",
        "apple-speech:zh_HK",
    ],
    "describe": ["qwen2.5-vl-3b-1024", "internvl3-9b-1024"],
    "action": ["qwen2.5-vl-3b-1024", "internvl3-9b-1024"],
    "summary": ["apple-fm-26"],
    "minutes": ["apple-fm-26"],
    "actions": ["apple-fm-26"],
    "receipt": ["apple-fm-26"],
}

IMAGE_MIMES = ("image/",)
AUDIO_MIMES = ("audio/",)
VIDEO_MIMES = ("video/mp4",)

DEFAULT_TASK_ORDER: tuple[str, ...] = (
    "transcript",
    "ocr",
    "describe",
    "action",
    "labels",
    "summary",
    "minutes",
    "actions",
    "receipt",
)

VLM_ENGINE_MODELS: dict[str, str] = {
    "qwen2.5-vl-3b-1024": "models--mlx-community--Qwen2.5-VL-3B-Instruct-4bit",
    "internvl3-9b-1024": "models--mlx-community--InternVL3-9B-4bit",
}

TASKS_BY_ENGINE: dict[str, tuple[str, ...]] = {
    "apple-vision-26": ("ocr", "labels"),
    "apple-dictation:zh_HK": ("transcript",),
    "apple-speech:zh_HK": ("transcript",),
    "whisper-v3-turbo:auto": ("transcript",),
    "qwen2.5-vl-3b-1024": ("describe", "action"),
    "internvl3-9b-1024": ("describe", "action"),
}

DEFAULT_ENGINE_ORDER: tuple[str, ...] = (
    "apple-vision-26",
    "apple-dictation:zh_HK",
    "whisper-v3-turbo:auto",
    "qwen2.5-vl-3b-1024",
)

TEXT_DOC_LABELS: frozenset[str] = frozenset(
    {
        "screenshot",
        "document",
        "printed_page",
        "handwriting",
        "receipt",
        "text",
        "webpage",
        "spreadsheet",
        "form",
        "newspaper",
        "book_page",
        "menu",
        "invoice",
        "letter",
        "screen",
    }
)

ENRICH_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS media_enrichments (
    sha256     TEXT NOT NULL,
    task       TEXT NOT NULL,
    engine     TEXT NOT NULL,
    lang       TEXT,
    text       TEXT,
    data_json  TEXT,
    elapsed_ms INTEGER,
    created_at TEXT NOT NULL,
    PRIMARY KEY (sha256, task, engine)
);

CREATE INDEX IF NOT EXISTS idx_enrich_sha256
    ON media_enrichments (sha256);

CREATE VIRTUAL TABLE IF NOT EXISTS media_enrichments_fts USING fts5(
    text,
    content='media_enrichments',
    content_rowid='rowid',
    tokenize='trigram'
);

CREATE TRIGGER IF NOT EXISTS media_enrichments_ai AFTER INSERT ON media_enrichments BEGIN
    INSERT INTO media_enrichments_fts(rowid, text)
    VALUES (new.rowid, COALESCE(new.text, ''));
END;

CREATE TRIGGER IF NOT EXISTS media_enrichments_ad AFTER DELETE ON media_enrichments BEGIN
    INSERT INTO media_enrichments_fts(media_enrichments_fts, rowid, text)
    VALUES ('delete', old.rowid, COALESCE(old.text, ''));
END;

CREATE TRIGGER IF NOT EXISTS media_enrichments_au AFTER UPDATE ON media_enrichments BEGIN
    INSERT INTO media_enrichments_fts(media_enrichments_fts, rowid, text)
    VALUES ('delete', old.rowid, COALESCE(old.text, ''));
    INSERT INTO media_enrichments_fts(rowid, text)
    VALUES (new.rowid, COALESCE(new.text, ''));
END;

CREATE TABLE IF NOT EXISTS thread_enrichments (
    chat_jid   TEXT NOT NULL,
    window_key TEXT NOT NULL,
    task       TEXT NOT NULL,
    engine     TEXT NOT NULL,
    lang       TEXT,
    text       TEXT,
    data_json  TEXT,
    elapsed_ms INTEGER,
    created_at TEXT NOT NULL,
    PRIMARY KEY (chat_jid, window_key, task, engine)
);

CREATE INDEX IF NOT EXISTS idx_thread_enrich_chat_window
    ON thread_enrichments (chat_jid, window_key);

CREATE INDEX IF NOT EXISTS idx_thread_enrich_task_engine
    ON thread_enrichments (task, engine);

CREATE VIRTUAL TABLE IF NOT EXISTS thread_enrichments_fts USING fts5(
    text,
    content='thread_enrichments',
    content_rowid='rowid',
    tokenize='trigram'
);

CREATE TRIGGER IF NOT EXISTS thread_enrichments_ai AFTER INSERT ON thread_enrichments BEGIN
    INSERT INTO thread_enrichments_fts(rowid, text)
    VALUES (new.rowid, COALESCE(new.text, ''));
END;

CREATE TRIGGER IF NOT EXISTS thread_enrichments_ad AFTER DELETE ON thread_enrichments BEGIN
    INSERT INTO thread_enrichments_fts(thread_enrichments_fts, rowid, text)
    VALUES ('delete', old.rowid, COALESCE(old.text, ''));
END;

CREATE TRIGGER IF NOT EXISTS thread_enrichments_au AFTER UPDATE ON thread_enrichments BEGIN
    INSERT INTO thread_enrichments_fts(thread_enrichments_fts, rowid, text)
    VALUES ('delete', old.rowid, COALESCE(old.text, ''));
    INSERT INTO thread_enrichments_fts(rowid, text)
    VALUES (new.rowid, COALESCE(new.text, ''));
END;
"""


def enrich_db_path(vault_dir: Path) -> Path:
    return vault_dir / ENRICH_DB_NAME


def has_enrich_db(vault_dir: Path | None) -> bool:
    return bool(vault_dir is not None and enrich_db_path(vault_dir).is_file())


def init_enrich_db(vault_dir: Path) -> Path:
    """Create private vault enrichment DB (<vault_dir>/enrich.sqlite)."""
    vault_dir.mkdir(parents=True, exist_ok=True)
    chmod_private(vault_dir, is_dir=True)
    db_path = enrich_db_path(vault_dir)
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.executescript(ENRICH_SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()
    chmod_private(db_path)
    return db_path


def connect_enrich(vault_dir: Path, readonly: bool = False) -> sqlite3.Connection:
    db_path = enrich_db_path(vault_dir)
    if readonly:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30.0)
    else:
        conn = sqlite3.connect(str(db_path), timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL;")
    conn.row_factory = sqlite3.Row
    return conn


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def has_thread_enrich_table(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='thread_enrichments'"
    ).fetchone()
    return row is not None


def _normalize_enrichment_fields(
    row: dict[str, Any],
) -> tuple[str | None, str, str | None, int | None, str]:
    lang = row.get("lang")
    lang_str = str(lang).strip() if lang is not None and str(lang).strip() else None
    text = row.get("text")
    text_str = str(text) if text is not None else ""
    data_obj = row.get("data_json")
    if isinstance(data_obj, str):
        data_json = data_obj
    elif data_obj is not None:
        data_json = json.dumps(data_obj, ensure_ascii=False)
    else:
        data_json = None
    elapsed_raw = row.get("elapsed_ms")
    elapsed_ms = int(elapsed_raw) if isinstance(elapsed_raw, (int, float)) else None
    created_at = str(row.get("created_at") or _now_iso())
    return lang_str, text_str, data_json, elapsed_ms, created_at


def upsert_enrichment(conn: sqlite3.Connection, row: dict[str, Any]) -> bool:
    """Persist one adapter result row. Returns False if row is an error or invalid."""
    if row.get("error"):
        return False
    sha256 = str(row.get("sha256") or "").strip()
    task = str(row.get("task") or "").strip()
    engine = str(row.get("engine") or "").strip()
    if not sha256 or not task or not engine:
        return False
    lang_str, text_str, data_json, elapsed_ms, created_at = _normalize_enrichment_fields(row)

    conn.execute(
        """
        INSERT INTO media_enrichments
            (sha256, task, engine, lang, text, data_json, elapsed_ms, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(sha256, task, engine) DO UPDATE SET
            lang = excluded.lang,
            text = excluded.text,
            data_json = excluded.data_json,
            elapsed_ms = excluded.elapsed_ms,
            created_at = excluded.created_at
        """,
        (sha256, task, engine, lang_str, text_str, data_json, elapsed_ms, created_at),
    )
    return True


def upsert_thread_enrichment(conn: sqlite3.Connection, row: dict[str, Any]) -> bool:
    """Persist one thread-window enrichment row. Returns False if row is an error or invalid."""
    if row.get("error"):
        return False
    chat_jid = str(row.get("chat_jid") or "").strip()
    window_key = str(row.get("window_key") or "").strip()
    task = str(row.get("task") or "").strip()
    engine = str(row.get("engine") or "").strip()
    if not chat_jid or not window_key or not task or not engine:
        return False
    lang_str, text_str, data_json, elapsed_ms, created_at = _normalize_enrichment_fields(row)

    conn.execute(
        """
        INSERT INTO thread_enrichments
            (chat_jid, window_key, task, engine, lang, text, data_json, elapsed_ms, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(chat_jid, window_key, task, engine) DO UPDATE SET
            lang = excluded.lang,
            text = excluded.text,
            data_json = excluded.data_json,
            elapsed_ms = excluded.elapsed_ms,
            created_at = excluded.created_at
        """,
        (chat_jid, window_key, task, engine, lang_str, text_str, data_json, elapsed_ms, created_at),
    )
    return True


def effective_preferred_engines(preferred: dict[str, list[str]] | None = None) -> dict[str, list[str]]:
    merged = {k: list(v) for k, v in DEFAULT_PREFERRED_ENGINES.items()}
    if isinstance(preferred, dict):
        for k, v in preferred.items():
            if isinstance(v, list) and all(isinstance(x, str) for x in v):
                merged[str(k)] = list(v)
    return merged


def preferred_engine_rank(
    task: str,
    engine: str,
    preferred: dict[str, list[str]] | None = None,
) -> tuple[int, str]:
    """Return canonical (preference_index, engine) sort key for a (task, engine) pair."""
    order = effective_preferred_engines(preferred).get(task, [])
    try:
        idx = order.index(engine)
    except ValueError:
        idx = len(order)
    return (idx, engine)


def group_enrichments_by_sha(
    rows: list[sqlite3.Row | dict[str, Any]],
    preferred: dict[str, list[str]] | None = None,
) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """Group enrichment rows as {sha256: {task: [entry, ...]}}, ordered by preference."""
    pref = effective_preferred_engines(preferred)
    grouped: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for raw in rows:
        r = dict(raw)
        sha = str(r["sha256"])
        task = str(r["task"])
        data_val: Any = None
        if r.get("data_json"):
            try:
                data_val = json.loads(r["data_json"])
            except (TypeError, json.JSONDecodeError):
                data_val = None
        entry = {
            "engine": r["engine"],
            "lang": r.get("lang"),
            "text": r.get("text") or "",
            "data": data_val,
            "elapsed_ms": r.get("elapsed_ms"),
            "created_at": r.get("created_at"),
        }
        grouped.setdefault(sha, {}).setdefault(task, []).append(entry)

    for tasks_map in grouped.values():
        for task, entries in tasks_map.items():
            entries.sort(key=lambda e: preferred_engine_rank(task, e["engine"], pref))
    return grouped


def window_key_for_ts(sent_ts: float | int, window: str = "month") -> str:
    """Format a UTC Unix timestamp into a thread window key (YYYY-MM or YYYY-MM-DD)."""
    dt = datetime.fromtimestamp(float(sent_ts), tz=timezone.utc)
    if window == "month":
        return dt.strftime("%Y-%m")
    if window == "day":
        return dt.strftime("%Y-%m-%d")
    raise ValueError(f"Unsupported window: {window!r}")


def _fmt_msg_ts(sent_ts: float | int) -> str:
    return datetime.fromtimestamp(float(sent_ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M")


def _estimate_prompt_tokens(text: str) -> int:
    """Conservative token estimate for mixed CJK/ASCII text (~1.1/non-ASCII, ~1/3.5 ASCII, +10/line)."""
    if not text:
        return 0
    ascii_chars = sum(1 for ch in text if ord(ch) < 128)
    non_ascii_chars = len(text) - ascii_chars
    lines = text.count("\n") + 1
    return math.ceil(non_ascii_chars * 1.1 + ascii_chars / 3.5) + lines * 10


def _msg_char_cost(msg: dict[str, Any]) -> int:
    return len(msg["sender"]) + len(msg["ts"]) + len(msg["text"]) + len(msg["media_text"]) + 16


def _msg_token_cost(msg: dict[str, Any]) -> int:
    line = " ".join(p for p in (msg["ts"], msg["sender"], msg["text"], msg["media_text"]) if p)
    return _estimate_prompt_tokens(line)


def _apply_char_budget(msg: dict[str, Any], budget: int) -> dict[str, Any]:
    text = msg["text"]
    media_text = msg["media_text"]
    if len(text) + len(media_text) <= budget:
        return msg
    trimmed = dict(msg)
    if not media_text:
        trimmed["text"] = text[:budget]
    elif not text:
        trimmed["media_text"] = media_text[:budget]
    else:
        half = budget // 2
        if len(text) <= half:
            trimmed["media_text"] = media_text[: budget - len(text)]
        elif len(media_text) <= half:
            trimmed["text"] = text[: budget - len(media_text)]
        else:
            trimmed["text"] = text[:half]
            trimmed["media_text"] = media_text[: budget - half]
    return trimmed


def _trim_single_message(
    msg: dict[str, Any],
    *,
    max_chars: int,
    max_tokens: int,
) -> dict[str, Any]:
    overhead = len(msg["sender"]) + len(msg["ts"]) + 16
    trimmed = _apply_char_budget(msg, max(0, max_chars - overhead))
    while trimmed["text"] or trimmed["media_text"]:
        tok_cost = _msg_token_cost(trimmed)
        if tok_cost <= max_tokens:
            break
        cur_len = len(trimmed["text"]) + len(trimmed["media_text"])
        ratio = max(0.0, min(0.9, (max_tokens * 0.9) / max(tok_cost, 1)))
        next_budget = min(cur_len - 1, max(0, int(cur_len * ratio)))
        trimmed = _apply_char_budget(trimmed, next_budget)
    return trimmed


def _pack_window_messages(
    msgs: list[dict[str, Any]],
    *,
    task: str,
    max_chars: int,
    max_tokens: int,
) -> tuple[list[dict[str, Any]], bool]:
    costs = [(_msg_char_cost(m), _msg_token_cost(m)) for m in msgs]
    total_chars = sum(c for c, _ in costs)
    total_tokens = sum(t for _, t in costs)
    if total_chars <= max_chars and total_tokens <= max_tokens:
        selected = msgs
        truncated = False
    else:
        if task == "receipt":
            priority_idxs = [
                idx
                for idx, m in enumerate(msgs)
                if m["_has_ocr"] or _RECEIPT_HINT_RE.search(f"{m['text']} {m['media_text']}")
            ]
            priority_set = set(priority_idxs)
            other_idxs = [idx for idx in range(len(msgs)) if idx not in priority_set]
            scan_order = list(reversed(priority_idxs)) + list(reversed(other_idxs))
            fallback_idx = priority_idxs[-1] if priority_idxs else len(msgs) - 1
        else:
            scan_order = list(range(len(msgs) - 1, -1, -1))
            fallback_idx = len(msgs) - 1

        chosen: set[int] = set()
        used_chars = 0
        used_tokens = 0
        for idx in scan_order:
            c_cost, t_cost = costs[idx]
            if used_chars + c_cost <= max_chars and used_tokens + t_cost <= max_tokens:
                chosen.add(idx)
                used_chars += c_cost
                used_tokens += t_cost
        if chosen:
            selected = [msgs[i] for i in sorted(chosen)]
        else:
            selected = [
                _trim_single_message(
                    msgs[fallback_idx],
                    max_chars=max_chars,
                    max_tokens=max_tokens,
                )
            ]
        truncated = True

    cleaned = [
        {
            "stanza_id": m["stanza_id"],
            "ts": m["ts"],
            "sender": m["sender"],
            "text": m["text"],
            "media_text": m["media_text"],
        }
        for m in selected
    ]
    return cleaned, truncated


def _load_media_context_by_sha(
    enrich_conn: sqlite3.Connection | None,
    shas: set[str],
) -> dict[str, tuple[str, bool]]:
    if enrich_conn is None or not shas:
        return {}
    sorted_shas = sorted(shas)
    placeholders_tasks = ",".join("?" for _ in _MEDIA_CONTEXT_TASKS)
    rows: list[sqlite3.Row] = []
    for start in range(0, len(sorted_shas), 500):
        chunk = sorted_shas[start : start + 500]
        placeholders_shas = ",".join("?" for _ in chunk)
        rows.extend(
            enrich_conn.execute(
                f"""
                SELECT sha256, task, engine, lang, text, data_json, elapsed_ms, created_at
                FROM media_enrichments
                WHERE task IN ({placeholders_tasks})
                  AND sha256 IN ({placeholders_shas})
                """,
                (*_MEDIA_CONTEXT_TASKS, *chunk),
            ).fetchall()
        )
    grouped = group_enrichments_by_sha(rows)
    out: dict[str, tuple[str, bool]] = {}
    for sha, task_map in grouped.items():
        parts: list[str] = []
        has_ocr = False
        for t in _MEDIA_CONTEXT_TASKS:
            entries = task_map.get(t) or []
            best_text = ""
            for entry in entries:
                cand = str(entry.get("text") or "").strip()
                if cand:
                    best_text = cand
                    break
            if best_text:
                if t == "ocr":
                    has_ocr = True
                parts.append(f"[{t}] {best_text}")
        if parts:
            out[sha] = (" | ".join(parts), has_ocr)
    return out


def pending_thread_windows(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    task: str,
    engine: str,
    window: str = "month",
    window_key: str | None = None,
    chat_jid: str | None = None,
    newest_first: bool = True,
    limit: int | None = None,
    max_chars: int = DEFAULT_THREAD_MAX_CHARS,
    max_tokens: int | None = None,
) -> list[dict[str, Any]]:
    """Derive pending (chat_jid, window_key) thread-enrichment payloads read-only across layers."""
    if window not in ("month", "day"):
        raise ValueError(f"Unsupported window: {window!r}")
    if not has_any_layer(vault_dir, overlay_dir):
        return []
    eff_max_tokens = (
        max_tokens
        if max_tokens is not None
        else max(1, (max_chars * DEFAULT_THREAD_MAX_TOKENS) // DEFAULT_THREAD_MAX_CHARS)
    )

    with LayeredVaultReader(vault_dir, overlay_dir=overlay_dir) as reader:
        done_keys: set[tuple[str, str]] = set()
        if reader.enrich_conn is not None and has_thread_enrich_table(reader.enrich_conn):
            where = ["task = ?", "engine = ?"]
            params: list[Any] = [task, engine]
            if chat_jid:
                where.append("chat_jid = ?")
                params.append(chat_jid)
            if window_key:
                where.append("window_key = ?")
                params.append(window_key)
            for r in reader.enrich_conn.execute(
                f"SELECT chat_jid, window_key FROM thread_enrichments WHERE {' AND '.join(where)}",
                params,
            ).fetchall():
                done_keys.add((str(r["chat_jid"]), str(r["window_key"])))

        chat_names: dict[str, str] = {}
        msg_sql_where = ["sent_ts IS NOT NULL", "msg_type NOT IN (6, 10)"]
        msg_params: list[Any] = []
        if chat_jid:
            msg_sql_where.append("chat_jid = ?")
            msg_params.append(chat_jid)
        msg_sql = (
            "SELECT chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name, "
            "text, caption, link_title, media_sha256 "
            f"FROM messages WHERE {' AND '.join(msg_sql_where)}"
        )

        # Dedupe (chat_jid, stanza_id) across live + main: main wins, borrowing live media_sha256.
        deduped: dict[tuple[str, str], dict[str, Any]] = {}

        def _load_layer(conn: sqlite3.Connection | None, *, is_main: bool) -> None:
            if conn is None:
                return
            for cr in conn.execute("SELECT chat_jid, display_name FROM chats").fetchall():
                cj = str(cr["chat_jid"])
                dn = str(cr["display_name"] or "").strip()
                if dn and (is_main or cj not in chat_names):
                    chat_names[cj] = dn
            for mr in conn.execute(msg_sql, msg_params).fetchall():
                ts_val = mr["sent_ts"]
                if ts_val is None:
                    continue
                cj = str(mr["chat_jid"])
                stz = str(mr["stanza_id"] or "")
                wkey = window_key_for_ts(ts_val, window=window)
                if window_key and wkey != window_key:
                    continue
                if (cj, wkey) in done_keys:
                    continue
                key = (cj, stz)
                row = dict(mr)
                row["_window_key"] = wkey
                prev = deduped.get(key)
                if prev is None:
                    deduped[key] = row
                elif is_main:
                    if not row.get("media_sha256") and prev.get("media_sha256"):
                        row["media_sha256"] = prev["media_sha256"]
                    deduped[key] = row

        _load_layer(reader.overlay_conn, is_main=False)
        _load_layer(reader.main_conn, is_main=True)

        if not deduped:
            return []

        media_shas = {str(r["media_sha256"]) for r in deduped.values() if r.get("media_sha256")}
        media_ctx = _load_media_context_by_sha(reader.enrich_conn, media_shas)

        sender_jids = {
            str(r["sender_jid"])
            for r in deduped.values()
            if not r.get("is_from_me") and r.get("sender_jid")
        }
        window_chat_jids = {str(r["chat_jid"]) for r in deduped.values()}
        resolver = reader.identity_resolver(jids=sender_jids, chat_jids=window_chat_jids)

        grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for r in deduped.values():
            cj = str(r["chat_jid"])
            wkey = str(r["_window_key"])
            text_parts = [
                str(r.get(col) or "").strip()
                for col in ("text", "caption", "link_title")
            ]
            msg_text = "\n".join(p for p in text_parts if p)
            sha = str(r["media_sha256"]) if r.get("media_sha256") else ""
            media_text, has_ocr = media_ctx.get(sha, ("", False))
            if not msg_text and not media_text:
                continue

            if r.get("is_from_me"):
                sender = "Me"
            else:
                sjid = str(r["sender_jid"]).strip() if r.get("sender_jid") else None
                sname = str(r["sender_name"]).strip() if r.get("sender_name") else None
                if sjid:
                    resolved = resolver.resolve(sjid, chat_jid=cj, fallback_name=sname)["display_name"]
                    if resolved == UNRESOLVED_LID_LABEL:
                        sender = sname or sjid or "Unknown"
                    else:
                        sender = resolved or sname or sjid or "Unknown"
                else:
                    sender = sname or "Unknown"

            ts_num = float(r["sent_ts"])
            grouped.setdefault((cj, wkey), []).append(
                {
                    "_sent_ts": ts_num,
                    "stanza_id": str(r["stanza_id"] or ""),
                    "ts": _fmt_msg_ts(ts_num),
                    "sender": sender,
                    "text": msg_text,
                    "media_text": media_text,
                    "_has_ocr": has_ocr,
                }
            )

    if not grouped:
        return []

    ordered_keys = sorted(
        grouped.keys(),
        key=lambda kw: (kw[1], max(m["_sent_ts"] for m in grouped[kw]), kw[0]),
        reverse=newest_first,
    )
    if limit is not None and limit >= 0:
        ordered_keys = ordered_keys[:limit]

    payloads: list[dict[str, Any]] = []
    for cj, wkey in ordered_keys:
        msgs = sorted(grouped[(cj, wkey)], key=lambda m: (m["_sent_ts"], m["stanza_id"]))
        window_start = msgs[0]["ts"]
        window_end = msgs[-1]["ts"]
        packed, truncated = _pack_window_messages(
            msgs,
            task=task,
            max_chars=max_chars,
            max_tokens=eff_max_tokens,
        )
        payloads.append(
            {
                "chat_jid": cj,
                "window_key": wkey,
                "chat_name": chat_names.get(cj, cj),
                "task": task,
                "engine": engine,
                "lang_hint": "auto",
                "messages": packed,
                "window_start": window_start,
                "window_end": window_end,
                "message_count": len(packed),
                "total_messages": len(msgs),
                "truncated": truncated,
            }
        )
    return payloads


def _collect_blobs_from_db(
    base_dir: Path,
    *,
    mime_prefixes: tuple[str, ...],
    chat_jid: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Return {sha256: {sha256, path, mime, ext, size, latest_ts}} from one vault SQLite DB."""
    if not (base_dir / "vault.sqlite").is_file():
        return {}
    conn = connect_vault(base_dir, readonly=True)
    try:
        where_clauses = ["b.rel_disk_path IS NOT NULL"]
        params: list[Any] = []
        if mime_prefixes:
            like_parts = ["LOWER(b.mime) LIKE ?" for _ in mime_prefixes]
            where_clauses.append("(" + " OR ".join(like_parts) + ")")
            params.extend(f"{p.lower()}%" for p in mime_prefixes)
        if chat_jid:
            where_clauses.append("m.chat_jid = ?")
            params.append(chat_jid)
            join_sql = "JOIN messages m ON m.media_sha256 = b.sha256"
        else:
            join_sql = "LEFT JOIN messages m ON m.media_sha256 = b.sha256"
        sql = f"""
            SELECT b.sha256, b.rel_disk_path, b.mime, b.ext, b.size,
                   MAX(COALESCE(m.sent_ts, 0)) AS latest_ts
            FROM media_blobs b
            {join_sql}
            WHERE {' AND '.join(where_clauses)}
            GROUP BY b.sha256
        """
        out: dict[str, dict[str, Any]] = {}
        for r in conn.execute(sql, params).fetchall():
            disk_path = base_dir / "media" / r["rel_disk_path"]
            if not disk_path.is_file():
                continue
            out[str(r["sha256"])] = {
                "sha256": str(r["sha256"]),
                "path": str(disk_path),
                "mime": str(r["mime"] or ""),
                "ext": str(r["ext"] or ""),
                "size": int(r["size"] or 0),
                "latest_ts": float(r["latest_ts"] or 0.0),
            }
        return out
    finally:
        conn.close()


def pending_blobs(
    vault_dir: Path,
    *,
    tasks: tuple[str, ...],
    engine: str,
    mime_prefixes: tuple[str, ...],
    limit: int | None = None,
    chat_jid: str | None = None,
    overlay_dir: Path | None = None,
    newest_first: bool = True,
) -> list[dict[str, Any]]:
    """Derive pending blobs by LEFT JOIN logic: missing at least one requested (task, engine)."""
    odir = resolve_overlay_dir(vault_dir, overlay_dir)
    merged = _collect_blobs_from_db(vault_dir, mime_prefixes=mime_prefixes, chat_jid=chat_jid)
    for sha, info in _collect_blobs_from_db(odir, mime_prefixes=mime_prefixes, chat_jid=chat_jid).items():
        existing = merged.get(sha)
        if existing is None:
            merged[sha] = info
        elif info["latest_ts"] > existing["latest_ts"]:
            existing["latest_ts"] = info["latest_ts"]

    if not merged:
        return []

    done_by_sha: dict[str, set[str]] = {}
    if has_enrich_db(vault_dir):
        econn = connect_enrich(vault_dir, readonly=True)
        try:
            placeholders = ",".join("?" for _ in tasks)
            for r in econn.execute(
                f"SELECT sha256, task FROM media_enrichments WHERE engine = ? AND task IN ({placeholders})",
                (engine, *tasks),
            ).fetchall():
                done_by_sha.setdefault(str(r["sha256"]), set()).add(str(r["task"]))
        finally:
            econn.close()

    wanted = set(tasks)
    items: list[dict[str, Any]] = []
    for sha, info in merged.items():
        missing = [t for t in tasks if t not in done_by_sha.get(sha, set())]
        if not missing:
            continue
        item = dict(info)
        item["tasks"] = missing if len(wanted) > 1 else list(tasks)
        items.append(item)

    items.sort(key=lambda x: (x["latest_ts"], x["sha256"]), reverse=newest_first)
    if limit is not None and limit >= 0:
        items = items[:limit]
    return items


def _apple_adapter_source() -> Path:
    return Path(__file__).resolve().parent / "adapters" / "apple_enrich.swift"


def _whisper_adapter_script() -> Path:
    return Path(__file__).resolve().parent / "adapters" / "mlx_whisper_adapter.py"


def _vlm_adapter_script() -> Path:
    return Path(__file__).resolve().parent / "adapters" / "mlx_vlm_adapter.py"


def default_apple_bin_path() -> Path:
    override = os.environ.get("WA_VAULT_APPLE_ENRICH_BIN", "").strip()
    if override:
        return Path(override).expanduser()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "WhatsAppVault" / "bin" / "wa-enrich-apple"
    return Path.home() / ".cache" / "wa-vault" / "bin" / "wa-enrich-apple"


def ensure_apple_adapter_binary(bin_path: Path | None = None) -> Path:
    """Build wa-enrich-apple on demand from wa_vault/adapters/apple_enrich.swift."""
    if sys.platform != "darwin":
        raise RuntimeError("Apple Vision/Speech enrichment requires macOS.")
    src = _apple_adapter_source()
    if not src.is_file():
        raise FileNotFoundError(f"Missing Swift adapter source: {src}")
    target = bin_path if bin_path is not None else default_apple_bin_path()
    if target.is_file() and target.stat().st_mtime >= src.stat().st_mtime:
        return target
    created_parent = not target.parent.exists()
    target.parent.mkdir(parents=True, exist_ok=True)
    if created_parent or (bin_path is None and not os.environ.get("WA_VAULT_APPLE_ENRICH_BIN", "").strip()):
        chmod_private(target.parent, is_dir=True)
    tmp_target = target.with_suffix(".tmp")
    cmd = [
        "swiftc",
        "-O",
        "-parse-as-library",
        "-framework", "Speech",
        "-framework", "Vision",
        "-framework", "FoundationModels",
        "-framework", "AVFAudio",
        "-framework", "CoreGraphics",
        "-framework", "ImageIO",
        str(src),
        "-o", str(tmp_target),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        tmp_target.unlink(missing_ok=True)
        raise RuntimeError(f"Failed to compile wa-enrich-apple: {proc.stderr.strip()[:800]}")
    os.replace(tmp_target, target)
    os.chmod(target, 0o700)
    return target


def find_mlx_whisper_runtime() -> tuple[str, str] | None:
    """Locate offline Python executable with mlx_whisper + cached whisper-large-v3-turbo snapshot."""
    py_candidates = []
    env_py = os.environ.get("WA_VAULT_WHISPER_PYTHON", "").strip()
    if env_py:
        py_candidates.append(env_py)
    bench_py = Path.home() / "mlx-bench-venv" / "bin" / "python"
    if bench_py.is_file():
        py_candidates.append(str(bench_py))
    py_candidates.append(sys.executable)

    chosen_py = None
    for cand in py_candidates:
        if not Path(cand).is_file():
            continue
        chk = subprocess.run(
            [cand, "-c", "import mlx_whisper"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if chk.returncode == 0:
            chosen_py = cand
            break
    if not chosen_py:
        return None

    env_model = os.environ.get("WA_VAULT_WHISPER_MODEL", "").strip()
    if env_model and Path(env_model).is_dir():
        return chosen_py, env_model

    snaps = Path.home() / ".cache" / "huggingface" / "hub" / "models--mlx-community--whisper-large-v3-turbo" / "snapshots"
    if snaps.is_dir():
        for snap in sorted(snaps.iterdir()):
            if snap.is_dir() and (snap / "weights.safetensors").is_file():
                return chosen_py, str(snap)
    return None


def find_mlx_vlm_runtime(engine: str) -> tuple[str, str] | None:
    """Locate offline Python executable with mlx_vlm + PIL and cached VLM snapshot."""
    repo_dir = VLM_ENGINE_MODELS.get(engine)
    if not repo_dir:
        return None

    py_candidates: list[str] = []
    env_py = os.environ.get("WA_VAULT_VLM_PYTHON", "").strip()
    if env_py:
        py_candidates.append(env_py)
    bench_py = Path.home() / "mlx-bench-venv" / "bin" / "python"
    if bench_py.is_file():
        py_candidates.append(str(bench_py))
    py_candidates.append(sys.executable)

    probe_env = os.environ.copy()
    probe_env.update(
        {
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
            "KMP_DUPLICATE_LIB_OK": "TRUE",
        }
    )

    chosen_py = None
    for cand in py_candidates:
        if not Path(cand).is_file():
            continue
        chk = subprocess.run(
            [cand, "-c", "import mlx_vlm, PIL"],
            capture_output=True,
            text=True,
            timeout=15,
            env=probe_env,
        )
        if chk.returncode == 0:
            chosen_py = cand
            break
    if not chosen_py:
        return None

    env_model = os.environ.get("WA_VAULT_VLM_MODEL", "").strip()
    if env_model:
        env_path = Path(env_model).expanduser()
        if env_path.is_dir():
            return chosen_py, str(env_path)

    snaps = Path.home() / ".cache" / "huggingface" / "hub" / repo_dir / "snapshots"
    if snaps.is_dir():
        for snap in sorted(snaps.iterdir()):
            if snap.is_dir() and (snap / "config.json").is_file() and any(snap.glob("*.safetensors")):
                return chosen_py, str(snap)
    return None


def resolve_adapter_command(engine: str) -> tuple[list[str], dict[str, str], tuple[str, ...]]:
    """Return (command, extra_env, mime_prefixes) for a built-in engine ID."""
    if engine in THREAD_TASKS_BY_ENGINE:
        binary = ensure_apple_adapter_binary()
        return [str(binary), "--engine-id", engine], {}, ()
    if engine == "apple-vision-26":
        binary = ensure_apple_adapter_binary()
        return [str(binary), "--engine-id", engine], {}, IMAGE_MIMES
    if engine.startswith("apple-dictation:") or engine.startswith("apple-speech:"):
        binary = ensure_apple_adapter_binary()
        return [str(binary), "--engine-id", engine], {}, AUDIO_MIMES
    if engine == "whisper-v3-turbo:auto":
        rt = find_mlx_whisper_runtime()
        if rt is None:
            raise RuntimeError(
                "Offline mlx_whisper or cached whisper-large-v3-turbo snapshot not found."
            )
        py_exe, snap_dir = rt
        env = {
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
        }
        return [py_exe, str(_whisper_adapter_script()), "--engine-id", engine, "--model-path", snap_dir], env, AUDIO_MIMES
    if engine in VLM_ENGINE_MODELS:
        rt = find_mlx_vlm_runtime(engine)
        if rt is None:
            raise RuntimeError(
                f"Offline mlx_vlm or cached snapshot for {engine} not found."
            )
        py_exe, snap_dir = rt
        env = {
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
            "KMP_DUPLICATE_LIB_OK": "TRUE",
        }
        return (
            [py_exe, str(_vlm_adapter_script()), "--engine-id", engine, "--model-path", snap_dir],
            env,
            IMAGE_MIMES + VIDEO_MIMES,
        )
    raise ValueError(f"Unsupported engine ID: {engine!r}")


def _extract_label_set(labels_entry: dict[str, Any] | None) -> set[str]:
    if not isinstance(labels_entry, dict):
        return set()
    out: set[str] = set()
    data = labels_entry.get("data")
    if isinstance(data, dict) and isinstance(data.get("labels"), list):
        for item in data["labels"]:
            if isinstance(item, dict) and item.get("label"):
                lbl = str(item["label"]).strip().lower()
                if lbl:
                    out.add(lbl)
            elif isinstance(item, str) and item.strip():
                out.add(item.strip().lower())
    if not out:
        raw_text = str(labels_entry.get("text") or "")
        for part in raw_text.split(","):
            lbl = part.strip().lower()
            if lbl:
                out.add(lbl)
    return out


def should_run_vlm_on_blob(
    mime: str,
    labels_entry: dict[str, Any] | None,
    ocr_entry: dict[str, Any] | None,
    *,
    include_screenshots: bool = False,
) -> tuple[bool, str]:
    """Pure selective gating decision for whether a blob needs Tier 2 VLM enrichment."""
    if include_screenshots:
        return True, "override"
    if (mime or "").lower().startswith("video/"):
        return True, "video"
    if labels_entry is None and ocr_entry is None:
        return False, "missing_tier0"

    labels = _extract_label_set(labels_entry)
    ocr_text = str(ocr_entry.get("text") or "") if isinstance(ocr_entry, dict) else ""
    ocr_chars = len("".join(ocr_text.split()))
    ocr_data = ocr_entry.get("data") if isinstance(ocr_entry, dict) else None

    if isinstance(ocr_data, dict) and ocr_data.get("line_count") is not None:
        line_count = int(ocr_data["line_count"])
    else:
        line_count = sum(1 for ln in ocr_text.splitlines() if ln.strip())

    if isinstance(ocr_data, dict) and ocr_data.get("tables_count") is not None:
        tables_count = int(ocr_data["tables_count"])
    else:
        tables_count = 0

    non_doc_labels = labels - TEXT_DOC_LABELS
    has_doc_label = bool(labels & TEXT_DOC_LABELS)

    if "screenshot" in labels and not non_doc_labels and (ocr_chars >= 40 or line_count >= 4):
        return False, "screenshot_text"
    if has_doc_label and not non_doc_labels and (ocr_chars >= 80 or line_count >= 6 or tables_count > 0):
        return False, "document_text"
    if ocr_chars >= 250 and line_count >= 12 and (has_doc_label or not labels):
        return False, "dense_text"
    return True, "eligible"


def filter_vlm_candidates(
    vault_dir: Path,
    items: list[dict[str, Any]],
    *,
    include_screenshots: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Filter VLM pending blobs using stored apple-vision-26 labels/ocr rows."""
    if not items:
        return [], {}

    tier0_by_sha: dict[str, dict[str, list[dict[str, Any]]]] = {}
    if not include_screenshots and has_enrich_db(vault_dir):
        img_shas = sorted(
            {
                str(it["sha256"])
                for it in items
                if not str(it.get("mime") or "").lower().startswith("video/")
            }
        )
        if img_shas:
            econn = connect_enrich(vault_dir, readonly=True)
            try:
                rows: list[sqlite3.Row] = []
                for start in range(0, len(img_shas), 500):
                    chunk = img_shas[start : start + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    rows.extend(
                        econn.execute(
                            f"""
                            SELECT sha256, task, engine, lang, text, data_json, elapsed_ms, created_at
                            FROM media_enrichments
                            WHERE engine = 'apple-vision-26'
                              AND task IN ('labels', 'ocr')
                              AND sha256 IN ({placeholders})
                            """,
                            chunk,
                        ).fetchall()
                    )
                tier0_by_sha = group_enrichments_by_sha(rows)
            finally:
                econn.close()

    kept: list[dict[str, Any]] = []
    skip_reasons: dict[str, int] = {}
    for item in items:
        sha = str(item["sha256"])
        task_map = tier0_by_sha.get(sha, {})
        labels_entry = (task_map.get("labels") or [None])[0]
        ocr_entry = (task_map.get("ocr") or [None])[0]
        keep, reason = should_run_vlm_on_blob(
            str(item.get("mime") or ""),
            labels_entry,
            ocr_entry,
            include_screenshots=include_screenshots,
        )
        if keep:
            kept.append(item)
        else:
            skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
    return kept, skip_reasons


def run_jsonl_adapter(
    cmd: list[str],
    requests: list[dict[str, Any]],
    *,
    extra_env: dict[str, str] | None = None,
    on_result: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Spawn a stateless JSONL adapter, stream requests on stdin, collect results/errors."""
    if not requests:
        return [], []
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=env,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    results: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    try:
        for req in requests:
            proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
        proc.stdin.flush()
        proc.stdin.close()

        for line in proc.stdout:
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError as exc:
                errors.append({"error": f"Invalid JSONL from adapter: {exc}", "raw": s[:200]})
                continue
            if obj.get("error"):
                errors.append(obj)
            else:
                results.append(obj)
                if on_result is not None:
                    on_result(obj)
        rc = proc.wait()
        if rc != 0:
            err_tail = proc.stderr.read().strip()[:500]
            errors.append({"error": f"Adapter exited with code {rc}", "stderr": err_tail})
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    return results, errors


def _filter_tasks_for_engine(engine: str, requested_tasks: list[str] | None) -> tuple[str, ...]:
    supported = TASKS_BY_ENGINE.get(engine, ())
    if not requested_tasks or "all" in requested_tasks:
        return supported
    return tuple(t for t in requested_tasks if t in supported)


def run_enrich(
    vault_dir: Path,
    *,
    engines: list[str] | None = None,
    tasks: list[str] | None = None,
    limit: int | None = None,
    chat_jid: str | None = None,
    overlay_dir: Path | None = None,
    newest_first: bool = True,
    include_screenshots: bool = False,
    batch_commit: int = 25,
    adapter_runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run one or more local enrichment engines on pending vault media blobs."""
    t0 = time.monotonic()
    init_enrich_db(vault_dir)
    selected_engines = engines if engines else list(DEFAULT_ENGINE_ORDER)
    runner = adapter_runner or run_jsonl_adapter

    summary: dict[str, Any] = {
        "vault_dir": str(vault_dir),
        "engines": {},
        "total_written": 0,
        "total_errors": 0,
    }

    econn = connect_enrich(vault_dir, readonly=False)
    try:
        for engine in selected_engines:
            eff_tasks = _filter_tasks_for_engine(engine, tasks)
            if not eff_tasks:
                continue
            try:
                cmd, extra_env, mime_prefixes = resolve_adapter_command(engine)
            except Exception as exc:
                summary["engines"][engine] = {
                    "tasks": list(eff_tasks),
                    "pending": 0,
                    "skipped": 0,
                    "skip_reasons": {},
                    "written": 0,
                    "errors": 1,
                    "error_detail": str(exc),
                }
                summary["total_errors"] += 1
                if progress_cb:
                    progress_cb(f"[{engine}] skipped: {exc}")
                continue

            skip_reasons: dict[str, int] = {}
            if engine in VLM_ENGINE_MODELS:
                raw_todo = pending_blobs(
                    vault_dir,
                    tasks=eff_tasks,
                    engine=engine,
                    mime_prefixes=mime_prefixes,
                    limit=None,
                    chat_jid=chat_jid,
                    overlay_dir=overlay_dir,
                    newest_first=newest_first,
                )
                todo, skip_reasons = filter_vlm_candidates(
                    vault_dir,
                    raw_todo,
                    include_screenshots=include_screenshots,
                )
                if limit is not None and limit >= 0:
                    todo = todo[:limit]
            else:
                todo = pending_blobs(
                    vault_dir,
                    tasks=eff_tasks,
                    engine=engine,
                    mime_prefixes=mime_prefixes,
                    limit=limit,
                    chat_jid=chat_jid,
                    overlay_dir=overlay_dir,
                    newest_first=newest_first,
                )
            skipped_count = sum(skip_reasons.values())
            if progress_cb:
                progress_cb(
                    f"[{engine}] tasks={list(eff_tasks)} pending={len(todo)} skipped={skipped_count}"
                )

            written = 0
            pending_commit = 0

            def _save(obj: dict[str, Any]) -> None:
                nonlocal written, pending_commit
                if upsert_enrichment(econn, obj):
                    written += 1
                    pending_commit += 1
                    if pending_commit >= batch_commit:
                        econn.commit()
                        pending_commit = 0

            reqs = [
                {
                    "sha256": item["sha256"],
                    "path": item["path"],
                    "mime": item["mime"],
                    "tasks": item["tasks"],
                    "lang_hint": "auto",
                }
                for item in todo
            ]
            _, errs = runner(cmd, reqs, extra_env=extra_env, on_result=_save)
            if pending_commit > 0:
                econn.commit()

            err_count = len(errs)
            summary["engines"][engine] = {
                "tasks": list(eff_tasks),
                "pending": len(todo),
                "skipped": skipped_count,
                "skip_reasons": skip_reasons,
                "written": written,
                "errors": err_count,
                "sample_errors": errs[:3] if errs else [],
            }
            summary["total_written"] += written
            summary["total_errors"] += err_count
    finally:
        econn.close()

    summary["elapsed_s"] = round(time.monotonic() - t0, 2)
    return summary


def _filter_thread_tasks_for_engine(engine: str, requested_tasks: list[str] | None) -> tuple[str, ...]:
    supported = THREAD_TASKS_BY_ENGINE.get(engine, ())
    if not requested_tasks or "all" in requested_tasks:
        return supported
    return tuple(t for t in requested_tasks if t in supported)


def _fallback_thread_text(task: str, data_obj: Any) -> str:
    if not isinstance(data_obj, dict):
        return ""
    parts: list[str] = []
    if task == "minutes":
        for k in ("title", "summary"):
            v = str(data_obj.get(k) or "").strip()
            if v:
                parts.append(v)
        for sec in ("key_points", "decisions", "open_questions"):
            items = data_obj.get(sec)
            if isinstance(items, list):
                for it in items:
                    if isinstance(it, dict):
                        txt = str(it.get("text") or "").strip()
                        if txt:
                            parts.append(txt)
    elif task == "actions":
        items = data_obj.get("items")
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                seg = " ".join(
                    str(it.get(k) or "").strip()
                    for k in ("title", "owner", "location", "due_or_start", "notes")
                    if str(it.get(k) or "").strip()
                )
                if seg:
                    parts.append(seg)
    elif task == "receipt":
        items = data_obj.get("receipts")
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                total = it.get("total")
                total_str = "" if total is None else str(total)
                seg = " ".join(
                    s
                    for s in (
                        str(it.get("merchant") or "").strip(),
                        str(it.get("date") or "").strip(),
                        str(it.get("currency") or "").strip(),
                        total_str,
                        str(it.get("category") or "").strip(),
                        str(it.get("summary") or "").strip(),
                    )
                    if s
                )
                if seg:
                    parts.append(seg)
    return "\n".join(parts)


def run_thread_enrich(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    engines: list[str] | None = None,
    tasks: list[str] | None = None,
    window: str = "month",
    window_key: str | None = None,
    chat_jid: str | None = None,
    newest_first: bool = True,
    limit: int | None = None,
    max_chars: int = DEFAULT_THREAD_MAX_CHARS,
    max_tokens: int | None = None,
    runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    batch_commit: int = 10,
) -> dict[str, Any]:
    """Run local-only thread-window enrichment (minutes/actions/receipt) into enrich.sqlite."""
    t0 = time.monotonic()
    db_path = init_enrich_db(vault_dir)
    selected_engines = engines if engines else list(DEFAULT_THREAD_ENGINE_ORDER)
    exec_runner = runner or run_jsonl_adapter

    summary: dict[str, Any] = {
        "vault_dir": str(vault_dir),
        "scope": "thread",
        "window": window,
        "engines": {},
        "total_written": 0,
        "total_errors": 0,
    }

    econn = connect_enrich(vault_dir, readonly=False)
    try:
        for engine in selected_engines:
            eff_tasks = _filter_thread_tasks_for_engine(engine, tasks)
            if not eff_tasks:
                continue
            try:
                cmd, extra_env, _ = resolve_adapter_command(engine)
            except Exception as exc:
                summary["engines"][engine] = {
                    "tasks": list(eff_tasks),
                    "pending": 0,
                    "written": 0,
                    "errors": 1,
                    "error_detail": str(exc),
                }
                summary["total_errors"] += 1
                if progress_cb:
                    progress_cb(f"[{engine}] skipped: {exc}")
                continue

            eng_pending = 0
            eng_written = 0
            eng_errors: list[dict[str, Any]] = []
            pending_commit = 0

            for task in eff_tasks:
                reqs = pending_thread_windows(
                    vault_dir,
                    overlay_dir=overlay_dir,
                    task=task,
                    engine=engine,
                    window=window,
                    window_key=window_key,
                    chat_jid=chat_jid,
                    newest_first=newest_first,
                    limit=limit,
                    max_chars=max_chars,
                    max_tokens=max_tokens,
                )
                eng_pending += len(reqs)
                if progress_cb:
                    progress_cb(f"[{engine}] task={task} pending={len(reqs)}")
                if not reqs:
                    continue

                meta_by_key = {
                    (r["chat_jid"], r["window_key"], r["task"]): r
                    for r in reqs
                }

                def _save(obj: dict[str, Any]) -> None:
                    nonlocal eng_written, pending_commit
                    if obj.get("error"):
                        return
                    merged_obj = dict(obj)
                    key = (
                        str(merged_obj.get("chat_jid") or ""),
                        str(merged_obj.get("window_key") or ""),
                        str(merged_obj.get("task") or ""),
                    )
                    meta = meta_by_key.get(key)
                    raw_data = merged_obj.get("data_json")
                    data_obj: Any = None
                    if isinstance(raw_data, dict):
                        data_obj = dict(raw_data)
                    elif isinstance(raw_data, str) and raw_data.strip():
                        try:
                            parsed = json.loads(raw_data)
                            if isinstance(parsed, dict):
                                data_obj = parsed
                        except json.JSONDecodeError:
                            data_obj = None
                    if meta is not None:
                        if data_obj is None:
                            data_obj = {}
                        for mk in ("window_start", "window_end", "message_count", "total_messages", "truncated"):
                            if mk not in data_obj:
                                data_obj[mk] = meta[mk]
                        merged_obj["data_json"] = data_obj
                    if not str(merged_obj.get("text") or "").strip():
                        merged_obj["text"] = _fallback_thread_text(
                            str(merged_obj.get("task") or task),
                            data_obj,
                        )
                    if upsert_thread_enrichment(econn, merged_obj):
                        eng_written += 1
                        pending_commit += 1
                        if pending_commit >= batch_commit:
                            econn.commit()
                            pending_commit = 0

                _, errs = exec_runner(cmd, reqs, extra_env=extra_env, on_result=_save)
                if pending_commit > 0:
                    econn.commit()
                    pending_commit = 0
                eng_errors.extend(errs)

            err_count = len(eng_errors)
            summary["engines"][engine] = {
                "tasks": list(eff_tasks),
                "pending": eng_pending,
                "written": eng_written,
                "errors": err_count,
                "sample_errors": eng_errors[:3] if eng_errors else [],
            }
            summary["total_written"] += eng_written
            summary["total_errors"] += err_count
    finally:
        econn.close()
        if db_path.is_file():
            chmod_private(db_path)

    summary["elapsed_s"] = round(time.monotonic() - t0, 2)
    return summary


def enrich_status(vault_dir: Path, overlay_dir: Path | None = None) -> dict[str, Any]:
    """Summarize total media blobs vs stored enrichment counts per (task, engine)."""
    odir = resolve_overlay_dir(vault_dir, overlay_dir)
    img_blobs = _collect_blobs_from_db(vault_dir, mime_prefixes=IMAGE_MIMES)
    img_blobs.update(_collect_blobs_from_db(odir, mime_prefixes=IMAGE_MIMES))
    aud_blobs = _collect_blobs_from_db(vault_dir, mime_prefixes=AUDIO_MIMES)
    aud_blobs.update(_collect_blobs_from_db(odir, mime_prefixes=AUDIO_MIMES))
    vid_blobs = _collect_blobs_from_db(vault_dir, mime_prefixes=VIDEO_MIMES)
    vid_blobs.update(_collect_blobs_from_db(odir, mime_prefixes=VIDEO_MIMES))

    rows: list[dict[str, Any]] = []
    total_thread_rows = 0
    by_thread_task: dict[str, int] = {}
    by_thread_engine: dict[str, int] = {}
    if has_enrich_db(vault_dir):
        econn = connect_enrich(vault_dir, readonly=True)
        try:
            for r in econn.execute(
                """
                SELECT task, engine, COUNT(*) AS count,
                       ROUND(AVG(elapsed_ms), 1) AS avg_ms,
                       MAX(created_at) AS latest_at
                FROM media_enrichments
                GROUP BY task, engine
                ORDER BY task, engine
                """
            ).fetchall():
                rows.append(dict(r))
            if has_thread_enrich_table(econn):
                for r in econn.execute(
                    """
                    SELECT task, engine, COUNT(*) AS count
                    FROM thread_enrichments
                    GROUP BY task, engine
                    ORDER BY task, engine
                    """
                ).fetchall():
                    cnt = int(r["count"] or 0)
                    total_thread_rows += cnt
                    t = str(r["task"])
                    eng = str(r["engine"])
                    by_thread_task[t] = by_thread_task.get(t, 0) + cnt
                    by_thread_engine[eng] = by_thread_engine.get(eng, 0) + cnt
        finally:
            econn.close()

    return {
        "vault_dir": str(vault_dir),
        "enrich_db_exists": has_enrich_db(vault_dir),
        "enrich_db_path": str(enrich_db_path(vault_dir)),
        "total_image_blobs": len(img_blobs),
        "total_audio_blobs": len(aud_blobs),
        "total_video_blobs": len(vid_blobs),
        "enrichments": rows,
        "total_thread_rows": total_thread_rows,
        "by_thread_task": by_thread_task,
        "by_thread_engine": by_thread_engine,
    }
