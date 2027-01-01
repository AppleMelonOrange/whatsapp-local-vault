# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Local-only multi-engine media enrichment store (enrich.sqlite) and adapter runner."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wa_vault.crypto import chmod_private
from wa_vault.identity import UNRESOLVED_LID_LABEL, canonicalize_jid, strip_device_suffix
from wa_vault.layered import LayeredVaultReader, has_any_layer, resolve_overlay_dir
from wa_vault.schema import connect_vault

ENRICH_DB_NAME = "enrich.sqlite"

LLM_ENGINE_MODELS: dict[str, tuple[str, str]] = {
    "qwen3.6-35b-a3b-4bit": ("Qwen3.6-35B-A3B-4bit", "models--mlx-community--Qwen3.6-35B-A3B-4bit"),
    "qwen3.8-27b-4bit": ("Qwen3.8-27B-4bit", "models--mlx-community--Qwen3.8-27B-4bit"),
    "qwen3.5-27b-4bit": ("mlx-community--Qwen3.5-27B-4bit", "models--mlx-community--Qwen3.5-27B-4bit"),
}
DEFAULT_LLM_ENGINE = "qwen3.6-35b-a3b-4bit"

THREAD_TASKS: tuple[str, ...] = ("minutes", "actions", "receipt")
THREAD_ENGINE_ID = "apple-fm-26"
DEFAULT_THREAD_ENGINE_ORDER: tuple[str, ...] = (DEFAULT_LLM_ENGINE,)
DEFAULT_THREAD_MAX_CHARS = 5500
DEFAULT_THREAD_MAX_TOKENS = 2000
DEFAULT_LLM_THREAD_MAX_CHARS = 14000
DEFAULT_BRIEFING_MAX_CHARS = 16000
DEFAULT_PROFILE_MAX_CHARS = 12000
FAST_PROFILE_MAX_CHARS = 4500
FAST_TOPICS_DIR_MAX_CHARS = 1500
FAST_PROFILE_MIN_NEW_MSGS = 10
DEEP_PROFILE_MIN_NEW_MSGS = 5
PROFILE_GAP_RESYNC_SECONDS = 7 * 86400
TOPIC_RECLUSTER_THRESHOLD = 5

PROFILE_CATEGORIES: tuple[str, ...] = (
    "work_project",
    "family_household",
    "personal",
    "vendor_service",
    "finance_admin",
    "community_banter",
    "broadcast_info",
)
PROFILE_RELEVANCES: tuple[str, ...] = ("high", "medium", "low", "noise")
TOPIC_KINDS: tuple[str, ...] = (
    "project",
    "family",
    "finance",
    "vendor",
    "social",
    "other",
)
ANNOTATION_TARGET_TYPES: tuple[str, ...] = (
    "message",
    "media",
    "chat",
    "receipt",
    "action",
    "minutes",
    "topic",
    "briefing",
    "profile",
)
ANNOTATION_KINDS: tuple[str, ...] = ("context", "correction", "comment")

_TOPIC_NAME_STOP_WORDS: frozenset[str] = frozenset(
    {
        "group",
        "chat",
        "family",
        "hong",
        "kong",
        "the",
        "and",
        "for",
        "with",
        "team",
        "all",
        "new",
        "old",
        "test",
    }
)
_TOPIC_NAME_TOKEN_RE = re.compile(r"[a-z0-9]+|[\u3400-\u4dbf\u4e00-\u9fff]+")
_TOPIC_WORK_FIN_FAM_CATEGORIES: frozenset[str] = frozenset(
    {"work_project", "finance_admin", "family_household"}
)

THREAD_TASKS_BY_ENGINE: dict[str, tuple[str, ...]] = {
    THREAD_ENGINE_ID: THREAD_TASKS,
}
_MEDIA_CONTEXT_TASKS: tuple[str, ...] = ("ocr", "transcript", "describe", "action")

# Structural SSOT face-token constants. Keep in sync with face_sync.DEFAULT_FACE_ENGINE
# without importing face_sync at module level (face_sync imports enrich).
FACE_TOKEN_ENGINE = "arcface-r50-v1"
MAX_VLM_FACES = 6
MIN_VLM_FACE_SIZE = 0.035
_FACE_TOKEN_RE = re.compile(r"\[\[face:(\d+)\]\]")
_VLM_TAG_RE = re.compile(r"\[P(\d+)\]|\(P(\d+)\)|\bPerson\s+(\d+)\b|\bP(\d+)\b")


def _has_face_tables(enrich_conn: sqlite3.Connection | None) -> bool:
    if enrich_conn is None:
        return False
    rows = enrich_conn.execute(
        """
        SELECT name FROM sqlite_master
        WHERE type = 'table' AND name IN ('media_faces', 'media_face_matches', 'photos_people')
        """
    ).fetchall()
    return len(rows) == 3


def load_face_names_by_sha(
    enrich_conn: sqlite3.Connection | None,
    shas: Sequence[str],
    *,
    engine: str = FACE_TOKEN_ENGINE,
) -> dict[str, dict[int, str]]:
    """Load live {sha256: {face_idx: display_name}} from photos_people via media_face_matches."""
    uniq = sorted({str(s).strip() for s in shas if s and str(s).strip()})
    if not uniq or not _has_face_tables(enrich_conn):
        return {}
    assert enrich_conn is not None
    out: dict[str, dict[int, str]] = {}
    for start in range(0, len(uniq), 500):
        chunk = uniq[start : start + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = enrich_conn.execute(
            f"""
            SELECT m.sha256, m.face_idx, p.display_name
            FROM media_face_matches m
            JOIN photos_people p ON p.person_uuid = m.person_uuid AND p.engine = m.engine
            WHERE m.engine = ? AND m.sha256 IN ({placeholders})
            """,
            (engine, *chunk),
        ).fetchall()
        for r in rows:
            name = str(r["display_name"] or "").strip()
            if name:
                out.setdefault(str(r["sha256"]), {})[int(r["face_idx"])] = name
    return out


def resolve_face_tokens_in_text(
    text: str,
    face_names: Mapping[int, str],
    *,
    fallback: str = "someone",
) -> str:
    """Resolve [[face:<idx>]] tokens to live display names (or fallback if unmatched)."""
    if not text or "[[face:" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        idx = int(match.group(1))
        name = str(face_names.get(idx) or "").strip()
        if name:
            return name
        prefix = text[: match.start()].rstrip()
        if not prefix or prefix[-1] in ".!?\n:":
            return fallback[:1].upper() + fallback[1:] if fallback else ""
        return fallback

    return _FACE_TOKEN_RE.sub(_repl, text)


def resolve_enrichment_entries(
    grouped: dict[str, dict[str, list[dict[str, Any]]]],
    face_names_by_sha: Mapping[str, Mapping[int, str]],
) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """Resolve [[face:<idx>]] tokens in place across grouped enrichment entries."""
    for sha, task_map in grouped.items():
        face_names = face_names_by_sha.get(sha, {})
        for entries in task_map.values():
            for entry in entries:
                raw_text = entry.get("text")
                if isinstance(raw_text, str) and "[[face:" in raw_text:
                    entry["text"] = resolve_face_tokens_in_text(raw_text, face_names)
    return grouped


def select_vlm_faces_by_sha(
    enrich_conn: sqlite3.Connection | None,
    shas: Sequence[str],
    *,
    engine: str = FACE_TOKEN_ENGINE,
    max_faces: int = MAX_VLM_FACES,
    min_size: float = MIN_VLM_FACE_SIZE,
) -> dict[str, dict[str, Any]]:
    """Select matched face bboxes for VLM tagging (no display_name/person_uuid returned)."""
    uniq = sorted({str(s).strip() for s in shas if s and str(s).strip()})
    if not uniq or not _has_face_tables(enrich_conn):
        return {}
    assert enrich_conn is not None
    rows_by_sha: dict[str, list[sqlite3.Row]] = {}
    for start in range(0, len(uniq), 500):
        chunk = uniq[start : start + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = enrich_conn.execute(
            f"""
            SELECT f.sha256, f.face_idx, f.frame_idx, f.x, f.y, f.w, f.h, f.det_score,
                   m.person_uuid, m.score, p.display_name
            FROM media_faces f
            LEFT JOIN media_face_matches m
              ON m.sha256 = f.sha256 AND m.engine = f.engine AND m.face_idx = f.face_idx
            LEFT JOIN photos_people p
              ON p.person_uuid = m.person_uuid AND p.engine = f.engine
            WHERE f.engine = ? AND f.sha256 IN ({placeholders})
            ORDER BY f.sha256, f.face_idx
            """,
            (engine, *chunk),
        ).fetchall()
        for r in rows:
            rows_by_sha.setdefault(str(r["sha256"]), []).append(r)

    out: dict[str, dict[str, Any]] = {}
    for sha, frows in rows_by_sha.items():
        is_multiframe = any(r["frame_idx"] is not None for r in frows)
        if not is_multiframe:
            total_faces = len(frows)
            matched = [
                r
                for r in frows
                if r["person_uuid"] is not None and str(r["display_name"] or "").strip()
            ]
            if not matched:
                continue
            if total_faces == 1 and len(matched) == 1:
                kept = matched
            else:
                kept = [r for r in matched if max(float(r["w"] or 0.0), float(r["h"] or 0.0)) >= min_size]
            if not kept:
                continue
            if len(kept) > max_faces:
                kept = sorted(
                    kept,
                    key=lambda r: (
                        float(r["w"] or 0.0) * float(r["h"] or 0.0),
                        float(r["score"] or 0.0),
                        -int(r["face_idx"]),
                    ),
                    reverse=True,
                )[:max_faces]
            chosen = sorted(
                kept,
                key=lambda r: (
                    float(r["x"] or 0.0) + float(r["w"] or 0.0) / 2.0,
                    float(r["y"] or 0.0) + float(r["h"] or 0.0) / 2.0,
                    int(r["face_idx"]),
                ),
            )
            out[sha] = {
                "total_faces": total_faces,
                "face_engine": engine,
                "faces": [
                    {
                        "tag": f"P{i + 1}",
                        "face_idx": int(r["face_idx"]),
                        "x": float(r["x"]),
                        "y": float(r["y"]),
                        "w": float(r["w"]),
                        "h": float(r["h"]),
                    }
                    for i, r in enumerate(chosen)
                ],
                "face_indices": sorted(int(r["face_idx"]) for r in chosen),
            }
            continue

        has_unmatched = any(
            r["person_uuid"] is None or not str(r["display_name"] or "").strip()
            for r in frows
        )
        frame_counts = Counter(int(r["frame_idx"]) for r in frows if r["frame_idx"] is not None)
        max_faces_in_frame = max(frame_counts.values(), default=0)

        by_person: dict[str, list[sqlite3.Row]] = {}
        for r in frows:
            puuid = r["person_uuid"]
            if puuid is not None and str(r["display_name"] or "").strip():
                by_person.setdefault(str(puuid), []).append(r)
        if not by_person:
            continue

        is_solo_video = len(by_person) == 1 and not has_unmatched and max_faces_in_frame <= 1

        person_entries: list[dict[str, Any]] = []
        for prows in by_person.values():
            if is_solo_video:
                kept_rows = prows
            else:
                kept_rows = [
                    r
                    for r in prows
                    if max(float(r["w"] or 0.0), float(r["h"] or 0.0)) >= min_size
                ]
            if not kept_rows:
                continue

            def _row_rank(r: sqlite3.Row) -> tuple[float, float, int]:
                return (
                    float(r["score"] or 0.0),
                    float(r["w"] or 0.0) * float(r["h"] or 0.0),
                    -int(r["face_idx"]),
                )

            canon = max(kept_rows, key=_row_rank)
            best_by_frame: dict[int, sqlite3.Row] = {}
            for r in kept_rows:
                if r["frame_idx"] is None:
                    continue
                fi = int(r["frame_idx"])
                prev = best_by_frame.get(fi)
                if prev is None or _row_rank(r) > _row_rank(prev):
                    best_by_frame[fi] = r

            frame_boxes = sorted(
                [
                    {
                        "frame_idx": fi,
                        "x": float(r["x"]),
                        "y": float(r["y"]),
                        "w": float(r["w"]),
                        "h": float(r["h"]),
                    }
                    for fi, r in best_by_frame.items()
                ],
                key=lambda b: b["frame_idx"],
            )
            canon_x = float(canon["x"])
            canon_y = float(canon["y"])
            canon_w = float(canon["w"])
            canon_h = float(canon["h"])
            canon_face_idx = int(canon["face_idx"])
            person_entries.append(
                {
                    "face_idx": canon_face_idx,
                    "x": canon_x,
                    "y": canon_y,
                    "w": canon_w,
                    "h": canon_h,
                    "canon_area": canon_w * canon_h,
                    "canon_score": float(canon["score"] or 0.0),
                    "min_frame_idx": frame_boxes[0]["frame_idx"] if frame_boxes else 0,
                    "frame_boxes": frame_boxes,
                }
            )

        if not person_entries:
            continue

        if len(person_entries) > max_faces:
            person_entries = sorted(
                person_entries,
                key=lambda e: (
                    len(e["frame_boxes"]),
                    e["canon_area"],
                    e["canon_score"],
                    -e["face_idx"],
                ),
                reverse=True,
            )[:max_faces]

        chosen_people = sorted(
            person_entries,
            key=lambda e: (
                e["min_frame_idx"],
                e["x"] + e["w"] / 2.0,
                e["y"] + e["h"] / 2.0,
                e["face_idx"],
            ),
        )
        faces_out = [
            {
                "tag": f"P{i + 1}",
                "face_idx": e["face_idx"],
                "x": e["x"],
                "y": e["y"],
                "w": e["w"],
                "h": e["h"],
                "frame_boxes": e["frame_boxes"],
            }
            for i, e in enumerate(chosen_people)
        ]
        eff_total = (
            1
            if is_solo_video
            else max(2, len(chosen_people) + (1 if has_unmatched else 0), max_faces_in_frame)
        )
        out[sha] = {
            "total_faces": eff_total,
            "face_engine": engine,
            "faces": faces_out,
            "face_indices": sorted(f["face_idx"] for f in faces_out),
        }
    return out


def canonicalize_vlm_face_tags(text: str, faces: Sequence[Mapping[str, Any]]) -> str:
    """Replace transient VLM tags ([P1], Person 1, P1) with canonical [[face:<face_idx>]] tokens."""
    if not text or not faces:
        return text
    tag_num_to_face_idx: dict[str, int] = {}
    for f in faces:
        tag = str(f.get("tag") or "")
        if tag.startswith("P") and tag[1:].isdigit():
            tag_num_to_face_idx[tag[1:]] = int(f["face_idx"])
    if not tag_num_to_face_idx:
        return text

    def _repl(match: re.Match[str]) -> str:
        num = match.group(1) or match.group(2) or match.group(3) or match.group(4)
        if num in tag_num_to_face_idx:
            return f"[[face:{tag_num_to_face_idx[num]}]]"
        return match.group(0)

    return _VLM_TAG_RE.sub(_repl, text)
_PAYMENT_PROOF_RE = re.compile(
    r"(receipt|invoice|fps|payme|transferred|paid|reimburs|payment\s+confirmed|order\s+confirmed|"
    r"收據|發票|過數|過咗數|轉數快|找數|夾錢|付款|入數|已付|單據|付了|畀咗錢)",
    re.IGNORECASE,
)
_OCR_RECEIPT_CUE_RE = re.compile(
    r"(\d|[$€£¥￥]|HK\$|US\$|NT\$|MOP\$|HKD|USD|RMB|CNY|JPY|receipt|invoice|total|subtotal|"
    r"amount|paid|payment|收據|發票|總計|合計|付款|實付|小計)",
    re.IGNORECASE,
)
_RECEIPT_MEDIA_LABELS: frozenset[str] = frozenset(
    {"receipt", "invoice", "document", "printed_page", "form", "screenshot"}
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
    "minutes": [DEFAULT_LLM_ENGINE, "apple-fm-26"],
    "actions": [DEFAULT_LLM_ENGINE, "apple-fm-26"],
    "receipt": [DEFAULT_LLM_ENGINE, "apple-fm-26"],
    "topic_briefing": [DEFAULT_LLM_ENGINE],
    "profile_chat": [DEFAULT_LLM_ENGINE, THREAD_ENGINE_ID],
    "cluster_topics": [DEFAULT_LLM_ENGINE],
}

IMAGE_MIMES = ("image/",)
AUDIO_MIMES = ("audio/",)
VIDEO_MIMES = (
    "video/mp4",
    "video/quicktime",
    "video/x-m4v",
    "video/webm",
    "video/3gpp",
    "video/x-matroska",
)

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
    chat_jid      TEXT NOT NULL,
    window_key    TEXT NOT NULL,
    task          TEXT NOT NULL,
    engine        TEXT NOT NULL,
    lang          TEXT,
    text          TEXT,
    data_json     TEXT,
    elapsed_ms    INTEGER,
    created_at    TEXT NOT NULL,
    source_max_ts REAL NOT NULL DEFAULT 0,
    source_sig    TEXT NOT NULL DEFAULT '',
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

CREATE TABLE IF NOT EXISTS chat_profiles (
    chat_jid      TEXT NOT NULL,
    engine        TEXT NOT NULL,
    category      TEXT NOT NULL,
    relevance     TEXT NOT NULL,
    summary       TEXT NOT NULL,
    entities_json TEXT NOT NULL,
    data_json     TEXT,
    elapsed_ms    INTEGER,
    created_at    TEXT NOT NULL,
    source_max_ts REAL NOT NULL DEFAULT 0,
    source_sig    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (chat_jid, engine)
);

CREATE INDEX IF NOT EXISTS idx_chat_profiles_rel
    ON chat_profiles (engine, relevance, category);

CREATE VIRTUAL TABLE IF NOT EXISTS chat_profiles_fts USING fts5(
    summary,
    entities_json,
    content='chat_profiles',
    content_rowid='rowid',
    tokenize='trigram'
);

CREATE TRIGGER IF NOT EXISTS chat_profiles_ai AFTER INSERT ON chat_profiles BEGIN
    INSERT INTO chat_profiles_fts(rowid, summary, entities_json)
    VALUES (new.rowid, COALESCE(new.summary, ''), COALESCE(new.entities_json, ''));
END;

CREATE TRIGGER IF NOT EXISTS chat_profiles_ad AFTER DELETE ON chat_profiles BEGIN
    INSERT INTO chat_profiles_fts(chat_profiles_fts, rowid, summary, entities_json)
    VALUES ('delete', old.rowid, COALESCE(old.summary, ''), COALESCE(old.entities_json, ''));
END;

CREATE TRIGGER IF NOT EXISTS chat_profiles_au AFTER UPDATE ON chat_profiles BEGIN
    INSERT INTO chat_profiles_fts(chat_profiles_fts, rowid, summary, entities_json)
    VALUES ('delete', old.rowid, COALESCE(old.summary, ''), COALESCE(old.entities_json, ''));
    INSERT INTO chat_profiles_fts(rowid, summary, entities_json)
    VALUES (new.rowid, COALESCE(new.summary, ''), COALESCE(new.entities_json, ''));
END;

CREATE TABLE IF NOT EXISTS topic_clusters (
    topic_id      TEXT NOT NULL,
    engine        TEXT NOT NULL,
    name          TEXT NOT NULL,
    kind          TEXT NOT NULL,
    summary       TEXT NOT NULL,
    entities_json TEXT NOT NULL,
    data_json     TEXT,
    elapsed_ms    INTEGER,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (topic_id, engine)
);

CREATE TABLE IF NOT EXISTS topic_chats (
    topic_id   TEXT NOT NULL,
    engine     TEXT NOT NULL,
    chat_jid   TEXT NOT NULL,
    role       TEXT,
    confidence REAL,
    assigned_by TEXT NOT NULL DEFAULT '',
    source_sig  TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (topic_id, engine, chat_jid)
);

CREATE INDEX IF NOT EXISTS idx_topic_chats_chat
    ON topic_chats (chat_jid, engine);

CREATE VIRTUAL TABLE IF NOT EXISTS topic_clusters_fts USING fts5(
    name,
    summary,
    entities_json,
    content='topic_clusters',
    content_rowid='rowid',
    tokenize='trigram'
);

CREATE TRIGGER IF NOT EXISTS topic_clusters_ai AFTER INSERT ON topic_clusters BEGIN
    INSERT INTO topic_clusters_fts(rowid, name, summary, entities_json)
    VALUES (new.rowid, COALESCE(new.name, ''), COALESCE(new.summary, ''), COALESCE(new.entities_json, ''));
END;

CREATE TRIGGER IF NOT EXISTS topic_clusters_ad AFTER DELETE ON topic_clusters BEGIN
    INSERT INTO topic_clusters_fts(topic_clusters_fts, rowid, name, summary, entities_json)
    VALUES ('delete', old.rowid, COALESCE(old.name, ''), COALESCE(old.summary, ''), COALESCE(old.entities_json, ''));
END;

CREATE TRIGGER IF NOT EXISTS topic_clusters_au AFTER UPDATE ON topic_clusters BEGIN
    INSERT INTO topic_clusters_fts(topic_clusters_fts, rowid, name, summary, entities_json)
    VALUES ('delete', old.rowid, COALESCE(old.name, ''), COALESCE(old.summary, ''), COALESCE(old.entities_json, ''));
    INSERT INTO topic_clusters_fts(rowid, name, summary, entities_json)
    VALUES (new.rowid, COALESCE(new.name, ''), COALESCE(new.summary, ''), COALESCE(new.entities_json, ''));
END;

CREATE TABLE IF NOT EXISTS topic_briefings (
    topic_id      TEXT NOT NULL,
    window_key    TEXT NOT NULL,
    engine        TEXT NOT NULL,
    lang          TEXT,
    text          TEXT,
    data_json     TEXT,
    elapsed_ms    INTEGER,
    created_at    TEXT NOT NULL,
    source_max_ts REAL NOT NULL DEFAULT 0,
    source_sig    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (topic_id, window_key, engine)
);

CREATE INDEX IF NOT EXISTS idx_topic_briefings_topic
    ON topic_briefings (topic_id, window_key);

CREATE VIRTUAL TABLE IF NOT EXISTS topic_briefings_fts USING fts5(
    text,
    content='topic_briefings',
    content_rowid='rowid',
    tokenize='trigram'
);

CREATE TRIGGER IF NOT EXISTS topic_briefings_ai AFTER INSERT ON topic_briefings BEGIN
    INSERT INTO topic_briefings_fts(rowid, text)
    VALUES (new.rowid, COALESCE(new.text, ''));
END;

CREATE TRIGGER IF NOT EXISTS topic_briefings_ad AFTER DELETE ON topic_briefings BEGIN
    INSERT INTO topic_briefings_fts(topic_briefings_fts, rowid, text)
    VALUES ('delete', old.rowid, COALESCE(old.text, ''));
END;

CREATE TRIGGER IF NOT EXISTS topic_briefings_au AFTER UPDATE ON topic_briefings BEGIN
    INSERT INTO topic_briefings_fts(topic_briefings_fts, rowid, text)
    VALUES ('delete', old.rowid, COALESCE(old.text, ''));
    INSERT INTO topic_briefings_fts(rowid, text)
    VALUES (new.rowid, COALESCE(new.text, ''));
END;

CREATE TABLE IF NOT EXISTS user_annotations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL,
    target_key  TEXT NOT NULL,
    chat_jid    TEXT,
    kind        TEXT NOT NULL DEFAULT 'context',
    note_text   TEXT NOT NULL,
    tags_json   TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_annot_target
    ON user_annotations (target_type, target_key);

CREATE INDEX IF NOT EXISTS idx_user_annot_chat
    ON user_annotations (chat_jid);

CREATE VIRTUAL TABLE IF NOT EXISTS user_annotations_fts USING fts5(
    note_text,
    tags_json,
    content='user_annotations',
    content_rowid='rowid',
    tokenize='trigram'
);

CREATE TRIGGER IF NOT EXISTS user_annotations_ai AFTER INSERT ON user_annotations BEGIN
    INSERT INTO user_annotations_fts(rowid, note_text, tags_json)
    VALUES (new.rowid, COALESCE(new.note_text, ''), COALESCE(new.tags_json, ''));
END;

CREATE TRIGGER IF NOT EXISTS user_annotations_ad AFTER DELETE ON user_annotations BEGIN
    INSERT INTO user_annotations_fts(user_annotations_fts, rowid, note_text, tags_json)
    VALUES ('delete', old.rowid, COALESCE(old.note_text, ''), COALESCE(old.tags_json, ''));
END;

CREATE TRIGGER IF NOT EXISTS user_annotations_au AFTER UPDATE ON user_annotations BEGIN
    INSERT INTO user_annotations_fts(user_annotations_fts, rowid, note_text, tags_json)
    VALUES ('delete', old.rowid, COALESCE(old.note_text, ''), COALESCE(old.tags_json, ''));
    INSERT INTO user_annotations_fts(rowid, note_text, tags_json)
    VALUES (new.rowid, COALESCE(new.note_text, ''), COALESCE(new.tags_json, ''));
END;
"""

FACE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS media_face_scans (
    sha256      TEXT NOT NULL,
    engine      TEXT NOT NULL,
    face_count  INTEGER NOT NULL DEFAULT 0,
    elapsed_ms  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (sha256, engine)
);

CREATE TABLE IF NOT EXISTS media_faces (
    sha256        TEXT NOT NULL,
    engine        TEXT NOT NULL,
    face_idx      INTEGER NOT NULL,
    frame_idx     INTEGER,
    x             REAL NOT NULL,
    y             REAL NOT NULL,
    w             REAL NOT NULL,
    h             REAL NOT NULL,
    det_score     REAL NOT NULL,
    embedding_f16 BLOB NOT NULL,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (sha256, engine, face_idx),
    FOREIGN KEY (sha256, engine) REFERENCES media_face_scans(sha256, engine) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_media_faces_engine ON media_faces(engine, sha256);

CREATE TABLE IF NOT EXISTS photos_people (
    person_uuid  TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    full_name    TEXT NOT NULL DEFAULT '',
    person_uri   TEXT NOT NULL DEFAULT '',
    sample_count INTEGER NOT NULL DEFAULT 0,
    centroid_f16 BLOB NOT NULL,
    engine       TEXT NOT NULL,
    synced_at    TEXT NOT NULL,
    is_priority  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS photos_person_seeds (
    person_uuid   TEXT NOT NULL,
    seed_idx      INTEGER NOT NULL,
    embedding_f16 BLOB NOT NULL,
    quality       REAL NOT NULL DEFAULT 0,
    source_kind   TEXT NOT NULL,
    PRIMARY KEY (person_uuid, seed_idx),
    FOREIGN KEY (person_uuid) REFERENCES photos_people(person_uuid) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS media_face_matches (
    sha256      TEXT NOT NULL,
    engine      TEXT NOT NULL,
    face_idx    INTEGER NOT NULL,
    person_uuid TEXT NOT NULL,
    score       REAL NOT NULL,
    margin      REAL NOT NULL,
    matched_at  TEXT NOT NULL,
    PRIMARY KEY (sha256, engine, face_idx),
    FOREIGN KEY (sha256, engine, face_idx) REFERENCES media_faces(sha256, engine, face_idx) ON DELETE CASCADE,
    FOREIGN KEY (person_uuid) REFERENCES photos_people(person_uuid) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_face_matches_person ON media_face_matches(person_uuid, sha256);
CREATE INDEX IF NOT EXISTS idx_face_matches_sha ON media_face_matches(sha256);
"""

_FACE_TABLES: tuple[str, ...] = (
    "media_face_scans",
    "media_faces",
    "photos_people",
    "photos_person_seeds",
    "media_face_matches",
)

PHOTOS_SYNC_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS photos_library_assets (
    library_id TEXT NOT NULL,
    asset_uuid TEXT NOT NULL,
    media_kind INTEGER NOT NULL DEFAULT 0,
    orig_size INTEGER NOT NULL DEFAULT 0,
    width INTEGER NOT NULL DEFAULT 0,
    height INTEGER NOT NULL DEFAULT 0,
    duration_s REAL NOT NULL DEFAULT 0,
    created_ts REAL,
    mod_ts REAL,
    rel_orig_path TEXT NOT NULL DEFAULT '',
    sha256 TEXT,
    dhash_hex TEXT,
    color_sig BLOB,
    visual_checked_at INTEGER,
    is_trashed INTEGER NOT NULL DEFAULT 0,
    is_hidden INTEGER NOT NULL DEFAULT 0,
    synced_at INTEGER NOT NULL,
    PRIMARY KEY (library_id, asset_uuid)
);
CREATE INDEX IF NOT EXISTS idx_pla_lib_size
    ON photos_library_assets(library_id, orig_size)
    WHERE is_trashed = 0 AND is_hidden = 0;
CREATE INDEX IF NOT EXISTS idx_pla_sha256
    ON photos_library_assets(sha256)
    WHERE sha256 IS NOT NULL AND is_trashed = 0 AND is_hidden = 0;

CREATE TABLE IF NOT EXISTS photos_asset_matches (
    sha256 TEXT NOT NULL,
    library_id TEXT NOT NULL,
    asset_uuid TEXT NOT NULL,
    match_kind TEXT NOT NULL CHECK(match_kind IN ('exact', 'visual')),
    distance REAL NOT NULL DEFAULT 0.0,
    checked_at INTEGER NOT NULL,
    PRIMARY KEY (sha256, library_id, asset_uuid),
    FOREIGN KEY (library_id, asset_uuid) REFERENCES photos_library_assets(library_id, asset_uuid) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_pam_sha256 ON photos_asset_matches(sha256);
CREATE INDEX IF NOT EXISTS idx_pam_lib ON photos_asset_matches(library_id);

CREATE TABLE IF NOT EXISTS photos_media_triage (
    sha256 TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK(state IN ('queued', 'ignored')),
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pmt_state ON photos_media_triage(state);

CREATE TABLE IF NOT EXISTS photos_library_asset_people (
    library_id TEXT NOT NULL,
    asset_uuid TEXT NOT NULL,
    person_uuid TEXT NOT NULL,
    PRIMARY KEY (library_id, asset_uuid, person_uuid),
    FOREIGN KEY (library_id, asset_uuid) REFERENCES photos_library_assets(library_id, asset_uuid) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_plap_lib_person
    ON photos_library_asset_people(library_id, person_uuid);

CREATE TABLE IF NOT EXISTS media_visual_fingerprints (
    sha256 TEXT PRIMARY KEY,
    width INTEGER NOT NULL DEFAULT 0,
    height INTEGER NOT NULL DEFAULT 0,
    dhash_hex TEXT,
    color_sig BLOB,
    duration_s REAL NOT NULL DEFAULT 0,
    fingerprinted_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS photos_ignored_chats (
    chat_jid TEXT PRIMARY KEY,
    ignored_at INTEGER NOT NULL
);
"""

_PHOTOS_SYNC_TABLES: tuple[str, ...] = (
    "photos_library_assets",
    "photos_asset_matches",
    "photos_media_triage",
    "photos_library_asset_people",
    "media_visual_fingerprints",
    "photos_ignored_chats",
)


_WATERMARK_MIGRATIONS: dict[str, tuple[tuple[str, str], ...]] = {
    "chat_profiles": (
        ("source_max_ts", "REAL NOT NULL DEFAULT 0"),
        ("source_sig", "TEXT NOT NULL DEFAULT ''"),
    ),
    "thread_enrichments": (
        ("source_max_ts", "REAL NOT NULL DEFAULT 0"),
        ("source_sig", "TEXT NOT NULL DEFAULT ''"),
    ),
    "topic_briefings": (
        ("source_max_ts", "REAL NOT NULL DEFAULT 0"),
        ("source_sig", "TEXT NOT NULL DEFAULT ''"),
    ),
    "topic_chats": (
        ("assigned_by", "TEXT NOT NULL DEFAULT ''"),
        ("source_sig", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ),
    "media_faces": (
        ("frame_idx", "INTEGER"),
    ),
    "photos_library_assets": (
        ("dhash_hex", "TEXT"),
        ("color_sig", "BLOB"),
        ("visual_checked_at", "INTEGER"),
    ),
    "photos_people": (
        ("is_priority", "INTEGER NOT NULL DEFAULT 0"),
    ),
}


def _parse_iso_epoch(raw: str) -> float:
    """Parse an ISO-8601 timestamp string (naive assumed UTC) into UTC epoch seconds, else 0.0."""
    s = str(raw or "").strip()
    if not s:
        return 0.0
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return 0.0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        return float(dt.timestamp())
    except (OSError, OverflowError, ValueError):
        return 0.0


def _parse_source_max_ts(raw: Any) -> float:
    """Parse a finite numeric watermark timestamp (excluding bool) as float, else 0.0."""
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        if math.isfinite(val):
            return val
    return 0.0


def _row_get(row: Any, key: str, default: Any = None) -> Any:
    """Read a field from a sqlite3.Row or dict, returning default if missing."""
    if row is None:
        return default
    if isinstance(row, sqlite3.Row):
        return row[key] if key in row.keys() else default
    if isinstance(row, dict):
        return row.get(key, default)
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return getattr(row, key, default)


def enrichment_tier(engine: str) -> str:
    """Return 'fast' for Apple FM on-device engine, otherwise 'deep'."""
    return "fast" if str(engine or "").strip() == THREAD_ENGINE_ID else "deep"


def is_enrichment_stale(row: Any, current_max_ts: float, current_sig: str) -> bool:
    """Return True if an enrichment row is missing, behind current_max_ts, or mismatched on non-empty source_sig."""
    if row is None:
        return True
    if float(current_max_ts or 0.0) > float(_row_get(row, "source_max_ts") or 0.0):
        return True
    row_sig = str(_row_get(row, "source_sig") or "")
    if row_sig and str(current_sig or "") != row_sig:
        return True
    return False


def pick_best_enrichment_row(
    rows: list[Any],
    task: str,
    preferred: dict[str, list[str]] | None = None,
) -> Any | None:
    """Select the freshest (highest source_max_ts, latest non-empty source_sig), then best-ranked row."""
    if not rows:
        return None
    max_ts = max(_parse_source_max_ts(_row_get(r, "source_max_ts")) for r in rows)
    candidates = [
        r for r in rows if _parse_source_max_ts(_row_get(r, "source_max_ts")) == max_ts
    ]
    non_empty_sigs = {
        sig for r in candidates if (sig := str(_row_get(r, "source_sig") or ""))
    }
    if len(non_empty_sigs) > 1:
        sig_rows = [r for r in candidates if str(_row_get(r, "source_sig") or "")]
        latest_row = max(
            sig_rows,
            key=lambda r: (
                _parse_iso_epoch(str(_row_get(r, "created_at") or "")),
                str(_row_get(r, "created_at") or ""),
            ),
        )
        winning_sig = str(_row_get(latest_row, "source_sig") or "")
        candidates = [
            r for r in candidates if str(_row_get(r, "source_sig") or "") == winning_sig
        ]
    return min(
        candidates,
        key=lambda r: preferred_engine_rank(task, str(_row_get(r, "engine") or ""), preferred),
    )


def _apply_face_schema(conn: sqlite3.Connection) -> None:
    """Execute FACE_SCHEMA_SQL statements individually so BEGIN IMMEDIATE stays intact."""
    for stmt in FACE_SCHEMA_SQL.split(";"):
        sql = stmt.strip()
        if sql:
            conn.execute(sql)


def _apply_photos_sync_schema(conn: sqlite3.Connection) -> None:
    """Execute PHOTOS_SYNC_SCHEMA_SQL statements individually so BEGIN IMMEDIATE stays intact."""
    for stmt in PHOTOS_SYNC_SCHEMA_SQL.split(";"):
        sql = stmt.strip()
        if sql:
            conn.execute(sql)


def _migrate_enrich_db(conn: sqlite3.Connection) -> None:
    """Idempotently add watermark columns, face schema tables, and backfill legacy enrich.sqlite rows."""
    _apply_face_schema(conn)
    _apply_photos_sync_schema(conn)
    existing_tables: set[str] = set()
    for table, cols in _WATERMARK_MIGRATIONS.items():
        existing = {
            str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        if not existing:
            continue
        existing_tables.add(table)
        for col, ddl in cols:
            if col not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

    for table in ("chat_profiles", "thread_enrichments", "topic_briefings"):
        if table not in existing_tables:
            continue
        rows = conn.execute(
            f"SELECT rowid, data_json, created_at FROM {table} WHERE source_max_ts = 0"
        ).fetchall()
        updates: list[tuple[float, int]] = []
        for rowid, data_json_raw, created_at_raw in rows:
            ts = 0.0
            if data_json_raw:
                try:
                    parsed = json.loads(data_json_raw)
                    if isinstance(parsed, dict):
                        ts = _parse_source_max_ts(parsed.get("latest_msg_ts"))
                except (TypeError, json.JSONDecodeError):
                    pass
            if ts <= 0.0:
                ts = _parse_iso_epoch(str(created_at_raw or ""))
            if ts > 0.0:
                updates.append((ts, int(rowid)))
        if updates:
            conn.executemany(
                f"UPDATE {table} SET source_max_ts = ? WHERE rowid = ?",
                updates,
            )

    if "topic_chats" in existing_tables:
        conn.execute("UPDATE topic_chats SET assigned_by = engine WHERE assigned_by = ''")


def ensure_enrich_migrated(vault_dir: Path) -> bool:
    """Fast-path read-only check; migrate legacy enrich.sqlite watermark columns or missing face tables."""
    if not has_enrich_db(vault_dir):
        return False
    ro_conn = connect_enrich(vault_dir, readonly=True)
    needs_migration = False
    try:
        for table, cols in _WATERMARK_MIGRATIONS.items():
            existing = {
                str(r[1]) for r in ro_conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if existing and any(col not in existing for col, _ in cols):
                needs_migration = True
                break
        if not needs_migration:
            required_tables = _FACE_TABLES + _PHOTOS_SYNC_TABLES
            placeholders = ",".join("?" for _ in required_tables)
            present_rows = ro_conn.execute(
                f"SELECT name FROM sqlite_master WHERE type='table' AND name IN ({placeholders})",
                required_tables,
            ).fetchall()
            if len({str(r[0]) for r in present_rows}) < len(required_tables):
                needs_migration = True
    finally:
        ro_conn.close()
    if not needs_migration:
        return False

    rw_conn = connect_enrich(vault_dir, readonly=False)
    try:
        rw_conn.execute("BEGIN IMMEDIATE")
        _migrate_enrich_db(rw_conn)
        rw_conn.commit()
    finally:
        rw_conn.close()
    chmod_private(enrich_db_path(vault_dir))
    return True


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
        conn.executescript(FACE_SCHEMA_SQL)
        conn.executescript(PHOTOS_SYNC_SCHEMA_SQL)
        _migrate_enrich_db(conn)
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


def has_chat_profiles_table(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='chat_profiles'"
    ).fetchone()
    return row is not None


def has_topic_clusters_table(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='topic_clusters'"
    ).fetchone()
    return row is not None


def has_topic_briefings_table(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='topic_briefings'"
    ).fetchone()
    return row is not None


def has_user_annotations_table(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='user_annotations'"
    ).fetchone()
    return row is not None


def canonical_target_key(target_type: str, target_key: str) -> str:
    """Validate annotation target_type and return normalized non-empty target_key."""
    tt = str(target_type or "").strip()
    if tt not in ANNOTATION_TARGET_TYPES:
        raise ValueError(
            f"target_type must be one of {ANNOTATION_TARGET_TYPES}; got {target_type!r}"
        )
    tk = str(target_key or "").strip()
    if not tk:
        raise ValueError("target_key must be a non-empty string.")
    return tk


def _validate_annotation_kind(kind: str) -> str:
    k = str(kind or "").strip()
    if k not in ANNOTATION_KINDS:
        raise ValueError(f"kind must be one of {ANNOTATION_KINDS}; got {kind!r}")
    return k


def _normalize_annotation_tags(tags: list[str] | None) -> list[str]:
    if tags is None:
        return []
    if not isinstance(tags, list):
        raise ValueError("tags must be a list of strings.")
    out: list[str] = []
    seen: set[str] = set()
    for raw in tags:
        val = str(raw or "").strip()
        if not val or val in seen:
            continue
        seen.add(val)
        out.append(val)
    return out


def _annotation_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    tags_raw = row["tags_json"]
    tags: list[str] = []
    if isinstance(tags_raw, str) and tags_raw.strip():
        try:
            parsed = json.loads(tags_raw)
            if isinstance(parsed, list):
                tags = [str(t) for t in parsed if str(t).strip()]
        except json.JSONDecodeError:
            tags = []
    return {
        "id": int(row["id"]),
        "target_type": str(row["target_type"]),
        "target_key": str(row["target_key"]),
        "chat_jid": row["chat_jid"],
        "kind": str(row["kind"]),
        "note_text": str(row["note_text"]),
        "tags": tags,
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
    }


def list_user_annotations(
    vault_dir: Path,
    *,
    target_type: str | None = None,
    target_key: str | None = None,
    chat_jid: str | None = None,
    q: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Read-only query for user annotations; never creates enrich.sqlite on reads."""
    if target_type is not None:
        tt = str(target_type).strip()
        if tt not in ANNOTATION_TARGET_TYPES:
            raise ValueError(
                f"target_type must be one of {ANNOTATION_TARGET_TYPES}; got {target_type!r}"
            )
    else:
        tt = None
    tk = str(target_key).strip() if target_key is not None and str(target_key).strip() else None
    cj = str(chat_jid).strip() if chat_jid is not None and str(chat_jid).strip() else None
    q_str = str(q or "").strip()
    lim = max(1, min(int(limit or 100), 1000))

    if not has_enrich_db(vault_dir):
        return []
    conn = connect_enrich(vault_dir, readonly=True)
    try:
        if not has_user_annotations_table(conn):
            return []
        clauses: list[str] = []
        params: list[Any] = []
        join_fts = False
        if tt is not None:
            clauses.append("a.target_type = ?")
            params.append(tt)
        if tk is not None:
            clauses.append("a.target_key = ?")
            params.append(tk)
        if cj is not None:
            clauses.append("a.chat_jid = ?")
            params.append(cj)
        if q_str:
            tokens = [tok for tok in q_str.split() if tok]
            if tokens and all(len(tok) >= 3 for tok in tokens):
                join_fts = True
                fts_query = " ".join('"' + tok.replace('"', '""') + '"' for tok in tokens)
                clauses.append("user_annotations_fts MATCH ?")
                params.append(fts_query)
            else:
                for tok in tokens:
                    like = f"%{tok.lower()}%"
                    clauses.append(
                        "(LOWER(a.note_text) LIKE ? OR LOWER(COALESCE(a.tags_json, '')) LIKE ?)"
                    )
                    params.extend([like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        from_sql = (
            "FROM user_annotations_fts f JOIN user_annotations a ON a.id = f.rowid"
            if join_fts
            else "FROM user_annotations a"
        )
        rows = conn.execute(
            f"""
            SELECT a.id, a.target_type, a.target_key, a.chat_jid, a.kind,
                   a.note_text, a.tags_json, a.created_at, a.updated_at
            {from_sql}
            {where_sql}
            ORDER BY a.updated_at DESC, a.id DESC
            LIMIT ?
            """,
            (*params, lim),
        ).fetchall()
        return [_annotation_row_to_dict(r) for r in rows]
    finally:
        conn.close()


def create_user_annotation(
    vault_dir: Path,
    *,
    target_type: str,
    target_key: str,
    note_text: str,
    chat_jid: str | None = None,
    kind: str = "context",
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Create a user annotation in enrich.sqlite (init DB if needed) with 0600 permissions."""
    tt = str(target_type or "").strip()
    tk = canonical_target_key(tt, target_key)
    k = _validate_annotation_kind(kind)
    body = str(note_text or "").strip()
    if not body:
        raise ValueError("note_text must be non-empty.")
    clean_tags = _normalize_annotation_tags(tags)
    tags_json = json.dumps(clean_tags, ensure_ascii=False)
    cj = str(chat_jid).strip() if chat_jid is not None and str(chat_jid).strip() else None
    if cj is None and tt in ("chat", "profile"):
        cj = tk

    db_path = init_enrich_db(vault_dir)
    now = _now_iso()
    conn = connect_enrich(vault_dir, readonly=False)
    try:
        cur = conn.execute(
            """
            INSERT INTO user_annotations
                (target_type, target_key, chat_jid, kind, note_text, tags_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (tt, tk, cj, k, body, tags_json, now, now),
        )
        conn.commit()
        row = conn.execute(
            """
            SELECT id, target_type, target_key, chat_jid, kind, note_text, tags_json, created_at, updated_at
            FROM user_annotations
            WHERE id = ?
            """,
            (int(cur.lastrowid),),
        ).fetchone()
        assert row is not None
        out = _annotation_row_to_dict(row)
    finally:
        conn.close()
    chmod_private(db_path)
    return out


def update_user_annotation(
    vault_dir: Path,
    annot_id: int,
    *,
    note_text: str | None = None,
    kind: str | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any] | None:
    """Update supplied fields of an annotation; returns updated dict or None if missing."""
    if not has_enrich_db(vault_dir):
        return None
    db_path = enrich_db_path(vault_dir)
    conn = connect_enrich(vault_dir, readonly=False)
    try:
        if not has_user_annotations_table(conn):
            return None
        existing = conn.execute(
            "SELECT id FROM user_annotations WHERE id = ?",
            (int(annot_id),),
        ).fetchone()
        if existing is None:
            return None

        sets: list[str] = []
        params: list[Any] = []
        if note_text is not None:
            body = str(note_text).strip()
            if not body:
                raise ValueError("note_text must be non-empty.")
            sets.append("note_text = ?")
            params.append(body)
        if kind is not None:
            sets.append("kind = ?")
            params.append(_validate_annotation_kind(kind))
        if tags is not None:
            sets.append("tags_json = ?")
            params.append(json.dumps(_normalize_annotation_tags(tags), ensure_ascii=False))

        if sets:
            sets.append("updated_at = ?")
            params.append(_now_iso())
            params.append(int(annot_id))
            conn.execute(
                f"UPDATE user_annotations SET {', '.join(sets)} WHERE id = ?",
                params,
            )
            conn.commit()

        row = conn.execute(
            """
            SELECT id, target_type, target_key, chat_jid, kind, note_text, tags_json, created_at, updated_at
            FROM user_annotations
            WHERE id = ?
            """,
            (int(annot_id),),
        ).fetchone()
        if row is None:
            return None
        out = _annotation_row_to_dict(row)
    finally:
        conn.close()
    chmod_private(db_path)
    return out


def delete_user_annotation(vault_dir: Path, annot_id: int) -> bool:
    """Delete an annotation by id; returns True if deleted, False if missing or no DB."""
    if not has_enrich_db(vault_dir):
        return False
    conn = connect_enrich(vault_dir, readonly=False)
    try:
        if not has_user_annotations_table(conn):
            return False
        cur = conn.execute("DELETE FROM user_annotations WHERE id = ?", (int(annot_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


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


def _watermark_fields(row: dict[str, Any]) -> tuple[float, str]:
    return _parse_source_max_ts(row.get("source_max_ts")), str(row.get("source_sig") or "")


def compute_source_sig(payload: Any) -> str:
    """Return canonical 16-hex SHA-256 prefix over sorted compact JSON."""
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def chat_profile_source_sig(
    msg_count: int,
    max_ts: float,
    media_text_count: int,
    max_chat_annot_updated_at: str,
) -> str:
    return compute_source_sig(
        [
            int(msg_count),
            round(float(max_ts or 0.0), 3),
            int(media_text_count),
            str(max_chat_annot_updated_at or ""),
        ]
    )


def thread_window_source_sig(
    msg_count: int,
    max_ts: float,
    media_text_count: int,
    max_window_annot_updated_at: str,
    *,
    task: str = "",
    anchor_stanza_ids: list[str] | set[str] | tuple[str, ...] | None = None,
) -> str:
    payload: list[Any] = [
        int(msg_count),
        round(float(max_ts or 0.0), 3),
        int(media_text_count),
        str(max_window_annot_updated_at or ""),
    ]
    if str(task or "") == "receipt":
        payload.append(
            compute_source_sig(sorted(set(str(s) for s in (anchor_stanza_ids or ()) if str(s))))
        )
    return compute_source_sig(payload)


def topic_briefing_source_sig(
    member_entries: list[tuple[str, str, str, str, float]] | tuple[tuple[str, str, str, str, float], ...],
    max_topic_annot_updated_at: str,
) -> str:
    normalized = sorted(
        (str(cj), str(role), str(min_sig), str(act_sig), round(float(max_ts or 0.0), 3))
        for cj, role, min_sig, act_sig, max_ts in member_entries
    )
    return compute_source_sig([normalized, str(max_topic_annot_updated_at or "")])


def assign_topics_source_sig(
    profile_sig: str,
    topic_ids: list[str] | set[str] | tuple[str, ...],
) -> str:
    return compute_source_sig(
        [str(profile_sig or ""), sorted(set(str(t) for t in topic_ids if str(t)))]
    )


def _format_annotations_info(rows: list[sqlite3.Row]) -> tuple[str, str]:
    if not rows:
        return "", ""
    ordered = sorted(
        rows,
        key=lambda r: (str(r["target_type"] or ""), str(r["target_key"] or ""), int(r["id"] or 0)),
    )
    # Hash full sorted annotation identity/content so same-second adds, edits, or deletions of older notes invalidate watermarks.
    version_sig = compute_source_sig(
        [
            (
                int(r["id"] or 0),
                str(r["target_type"] or ""),
                str(r["target_key"] or ""),
                str(r["kind"] or ""),
                str(r["note_text"] or ""),
                str(r["updated_at"] or ""),
            )
            for r in ordered
        ]
    )
    lines = []
    for r in ordered:
        note = str(r["note_text"] or "").strip()
        if not note:
            continue
        lines.append(f"- [{r['kind']}] ({r['target_type']}:{r['target_key']}) {note}")
    return version_sig, "\n".join(lines)


def _chat_annotations_info(
    enrich_conn: sqlite3.Connection | None,
    chat_jid: str,
) -> tuple[str, str]:
    """Return (max_updated_at, formatted_notes) for chat/profile/message annotations belonging to chat_jid."""
    if enrich_conn is None or not chat_jid or not has_user_annotations_table(enrich_conn):
        return "", ""
    msg_prefix = f"{chat_jid}:"
    rows = enrich_conn.execute(
        """
        SELECT id, target_type, target_key, chat_jid, kind, note_text, updated_at
        FROM user_annotations
        WHERE (target_type IN ('chat', 'profile') AND target_key = ?)
           OR (target_type = 'message' AND (chat_jid = ? OR substr(target_key, 1, ?) = ?))
        """,
        (chat_jid, chat_jid, len(msg_prefix), msg_prefix),
    ).fetchall()
    return _format_annotations_info(rows)


def _window_annotations_info(
    enrich_conn: sqlite3.Connection | None,
    chat_jid: str,
    window_key: str,
    stanza_ids: set[str],
) -> tuple[str, str]:
    """Return (max_updated_at, formatted_notes) for chat/profile, window-scoped, and in-window message notes."""
    if enrich_conn is None or not chat_jid or not has_user_annotations_table(enrich_conn):
        return "", ""
    win_exact = f"{chat_jid}|{window_key}"
    win_prefix = f"{chat_jid}|{window_key}|"
    msg_prefix = f"{chat_jid}:"
    rows = enrich_conn.execute(
        """
        SELECT id, target_type, target_key, chat_jid, kind, note_text, updated_at
        FROM user_annotations
        WHERE (target_type IN ('chat', 'profile') AND target_key = ?)
           OR (target_type IN ('minutes', 'action', 'receipt')
               AND (target_key = ? OR substr(target_key, 1, ?) = ?))
           OR (target_type = 'message' AND (chat_jid = ? OR substr(target_key, 1, ?) = ?))
        """,
        (chat_jid, win_exact, len(win_prefix), win_prefix, chat_jid, len(msg_prefix), msg_prefix),
    ).fetchall()
    matched: list[sqlite3.Row] = []
    for r in rows:
        if str(r["target_type"]) == "message":
            tk = str(r["target_key"] or "")
            if tk.startswith(msg_prefix):
                stz = tk[len(msg_prefix) :]
            elif str(r["chat_jid"] or "") == chat_jid:
                stz = tk
            else:
                continue
            if stz not in stanza_ids:
                continue
        matched.append(r)
    return _format_annotations_info(matched)


def _topic_annotations_info(
    enrich_conn: sqlite3.Connection | None,
    topic_id: str,
) -> tuple[str, str]:
    """Return (max_updated_at, formatted_notes) for topic and briefing annotations matching topic_id."""
    if enrich_conn is None or not topic_id or not has_user_annotations_table(enrich_conn):
        return "", ""
    brief_prefix = f"{topic_id}|"
    rows = enrich_conn.execute(
        """
        SELECT id, target_type, target_key, chat_jid, kind, note_text, updated_at
        FROM user_annotations
        WHERE (target_type = 'topic' AND target_key = ?)
           OR (target_type = 'briefing' AND (target_key = ? OR substr(target_key, 1, ?) = ?))
        """,
        (topic_id, topic_id, len(brief_prefix), brief_prefix),
    ).fetchall()
    return _format_annotations_info(rows)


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
    source_max_ts, source_sig = _watermark_fields(row)

    conn.execute(
        """
        INSERT INTO thread_enrichments
            (chat_jid, window_key, task, engine, lang, text, data_json, elapsed_ms, created_at, source_max_ts, source_sig)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(chat_jid, window_key, task, engine) DO UPDATE SET
            lang = excluded.lang,
            text = excluded.text,
            data_json = excluded.data_json,
            elapsed_ms = excluded.elapsed_ms,
            created_at = excluded.created_at,
            source_max_ts = excluded.source_max_ts,
            source_sig = excluded.source_sig
        """,
        (
            chat_jid,
            window_key,
            task,
            engine,
            lang_str,
            text_str,
            data_json,
            elapsed_ms,
            created_at,
            source_max_ts,
            source_sig,
        ),
    )
    return True


def upsert_topic_briefing(conn: sqlite3.Connection, row: dict[str, Any]) -> bool:
    """Persist one cross-chat topic briefing row. Returns False if row is an error or invalid."""
    if row.get("error"):
        return False
    topic_id = str(row.get("topic_id") or "").strip()
    window_key = str(row.get("window_key") or "").strip()
    engine = str(row.get("engine") or "").strip()
    if not topic_id or not window_key or not engine:
        return False
    lang_str, text_str, data_json, elapsed_ms, created_at = _normalize_enrichment_fields(row)
    source_max_ts, source_sig = _watermark_fields(row)

    conn.execute(
        """
        INSERT INTO topic_briefings
            (topic_id, window_key, engine, lang, text, data_json, elapsed_ms, created_at, source_max_ts, source_sig)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(topic_id, window_key, engine) DO UPDATE SET
            lang = excluded.lang,
            text = excluded.text,
            data_json = excluded.data_json,
            elapsed_ms = excluded.elapsed_ms,
            created_at = excluded.created_at,
            source_max_ts = excluded.source_max_ts,
            source_sig = excluded.source_sig
        """,
        (
            topic_id,
            window_key,
            engine,
            lang_str,
            text_str,
            data_json,
            elapsed_ms,
            created_at,
            source_max_ts,
            source_sig,
        ),
    )
    return True


def _encode_json_field(val: Any) -> str | None:
    if isinstance(val, str):
        return val
    if val is not None:
        return json.dumps(val, ensure_ascii=False)
    return None


def _encode_entities_json(row: dict[str, Any]) -> str:
    if "entities_json" in row and row["entities_json"] is not None:
        raw = row["entities_json"]
        if isinstance(raw, str):
            stripped = raw.strip()
            return stripped if stripped else "[]"
        return json.dumps(raw, ensure_ascii=False)
    raw = row.get("entities")
    if isinstance(raw, list):
        return json.dumps(raw, ensure_ascii=False)
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return "[]"
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return json.dumps(parsed, ensure_ascii=False)
        except json.JSONDecodeError:
            pass
        return json.dumps([stripped], ensure_ascii=False)
    return "[]"


def upsert_chat_profile(conn: sqlite3.Connection, row: dict[str, Any]) -> bool:
    """Persist one Stage 1 chat profile row. Rejects errors and invalid enums."""
    if row.get("error"):
        return False
    chat_jid = str(row.get("chat_jid") or "").strip()
    engine = str(row.get("engine") or "").strip()
    category = str(row.get("category") or "").strip().lower()
    relevance = str(row.get("relevance") or "").strip().lower()
    if (
        not chat_jid
        or not engine
        or category not in PROFILE_CATEGORIES
        or relevance not in PROFILE_RELEVANCES
    ):
        return False
    summary = str(row.get("summary") or "").strip()
    entities_json = _encode_entities_json(row)
    data_json = _encode_json_field(row.get("data_json"))
    elapsed_raw = row.get("elapsed_ms")
    elapsed_ms = int(elapsed_raw) if isinstance(elapsed_raw, (int, float)) else None
    created_at = str(row.get("created_at") or _now_iso())
    source_max_ts, source_sig = _watermark_fields(row)

    conn.execute(
        """
        INSERT INTO chat_profiles
            (chat_jid, engine, category, relevance, summary, entities_json, data_json, elapsed_ms, created_at, source_max_ts, source_sig)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(chat_jid, engine) DO UPDATE SET
            category = excluded.category,
            relevance = excluded.relevance,
            summary = excluded.summary,
            entities_json = excluded.entities_json,
            data_json = excluded.data_json,
            elapsed_ms = excluded.elapsed_ms,
            created_at = excluded.created_at,
            source_max_ts = excluded.source_max_ts,
            source_sig = excluded.source_sig
        """,
        (
            chat_jid,
            engine,
            category,
            relevance,
            summary,
            entities_json,
            data_json,
            elapsed_ms,
            created_at,
            source_max_ts,
            source_sig,
        ),
    )
    return True


def replace_topics_for_engine(
    conn: sqlite3.Connection,
    engine: str,
    topics: list[dict[str, Any]],
    *,
    elapsed_ms: int | None = None,
) -> int:
    """Atomically replace all Stage 2 topic_clusters and topic_chats for one engine."""
    eng = str(engine or "").strip()
    if not eng:
        raise ValueError("engine must be non-empty")

    default_elapsed = int(elapsed_ms) if isinstance(elapsed_ms, (int, float)) else None
    prepared: list[tuple[tuple[Any, ...], list[tuple[Any, ...]]]] = []
    seen_topic_ids: set[str] = set()
    for item in topics:
        if not isinstance(item, dict):
            continue
        topic_id = str(item.get("topic_id") or "").strip()
        name = str(item.get("name") or "").strip()
        if not topic_id or not name or topic_id in seen_topic_ids:
            continue
        seen_topic_ids.add(topic_id)
        raw_kind = str(item.get("kind") or "").strip().lower()
        kind = raw_kind if raw_kind in TOPIC_KINDS else "other"
        summary = str(item.get("summary") or "").strip()
        entities_json = _encode_entities_json(item)

        data_obj = item.get("data_json")
        rationale = str(item.get("rationale") or "").strip()
        if isinstance(data_obj, dict):
            merged_data = dict(data_obj)
            if rationale and "rationale" not in merged_data:
                merged_data["rationale"] = rationale
            data_json = json.dumps(merged_data, ensure_ascii=False)
        elif isinstance(data_obj, str):
            data_json = data_obj
        elif rationale:
            data_json = json.dumps({"rationale": rationale}, ensure_ascii=False)
        else:
            data_json = None

        t_elapsed_raw = item.get("elapsed_ms")
        eff_elapsed = int(t_elapsed_raw) if isinstance(t_elapsed_raw, (int, float)) else default_elapsed
        created_at = str(item.get("created_at") or _now_iso())

        chat_rows: list[tuple[Any, ...]] = []
        seen_chats: set[str] = set()
        raw_chats = item.get("chats")
        if isinstance(raw_chats, list):
            for ch in raw_chats:
                if not isinstance(ch, dict):
                    continue
                cj = str(ch.get("chat_jid") or "").strip()
                if not cj or cj in seen_chats:
                    continue
                seen_chats.add(cj)
                role_raw = ch.get("role")
                role = str(role_raw).strip() if role_raw is not None and str(role_raw).strip() else None
                conf_raw = ch.get("confidence")
                conf: float | None
                if isinstance(conf_raw, (int, float)) and not isinstance(conf_raw, bool):
                    conf = round(max(0.0, min(1.0, float(conf_raw))), 4)
                else:
                    conf = None
                assigned_by = str(ch.get("assigned_by") or eng)
                tc_source_sig = str(ch.get("source_sig") or "")
                tc_updated_at = str(ch.get("updated_at") or created_at)
                chat_rows.append(
                    (topic_id, eng, cj, role, conf, assigned_by, tc_source_sig, tc_updated_at)
                )

        prepared.append(
            (
                (topic_id, eng, name, kind, summary, entities_json, data_json, eff_elapsed, created_at),
                chat_rows,
            )
        )

    was_in_tx = conn.in_transaction
    conn.execute("SAVEPOINT replace_topics_sp")
    try:
        conn.execute("DELETE FROM topic_chats WHERE engine = ?", (eng,))
        conn.execute("DELETE FROM topic_clusters WHERE engine = ?", (eng,))
        for cluster_row, chat_rows in prepared:
            conn.execute(
                """
                INSERT INTO topic_clusters
                    (topic_id, engine, name, kind, summary, entities_json, data_json, elapsed_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                cluster_row,
            )
            if chat_rows:
                conn.executemany(
                    """
                    INSERT INTO topic_chats
                        (topic_id, engine, chat_jid, role, confidence, assigned_by, source_sig, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    chat_rows,
                )
        conn.execute(
            """
            DELETE FROM topic_briefings
            WHERE engine = ?
              AND topic_id NOT IN (SELECT topic_id FROM topic_clusters WHERE engine = ?)
            """,
            (eng, eng),
        )
        conn.execute("RELEASE SAVEPOINT replace_topics_sp")
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT replace_topics_sp")
        conn.execute("RELEASE SAVEPOINT replace_topics_sp")
        raise
    if not was_in_tx:
        conn.commit()
    return len(prepared)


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


def find_receipt_anchor_indices(
    msgs: list[dict[str, Any]],
    media_labels_by_sha: dict[str, set[str]] | None = None,
) -> list[int]:
    """Identify indices of proof-bearing receipt/payment messages inside a window."""
    labels_map = media_labels_by_sha or {}
    anchors: list[int] = []
    for idx, m in enumerate(msgs):
        mime = str(m.get("media_mime") or "").strip().lower()
        fname = str(m.get("media_filename") or "").strip().lower()
        sha = str(m.get("media_sha256") or "").strip()
        ocr_text = str(m.get("_ocr_text") or m.get("ocr_text") or "")
        is_media_anchor = (
            (mime.startswith("image/") or mime == "application/pdf")
            and (
                bool(ocr_text and _OCR_RECEIPT_CUE_RE.search(ocr_text))
                or bool(sha and (labels_map.get(sha, set()) & _RECEIPT_MEDIA_LABELS))
                or fname.endswith(".pdf")
            )
        )
        text_for_proof = "\n".join(
            p for p in (str(m.get("text") or ""), str(m.get("caption") or "")) if p
        )
        is_text_anchor = bool(text_for_proof and _PAYMENT_PROOF_RE.search(text_for_proof))
        if is_media_anchor or is_text_anchor:
            anchors.append(idx)
    return anchors


def _build_receipt_intervals(
    msgs: list[dict[str, Any]],
    anchors: list[int],
    *,
    pad_msgs: int = 3,
    burst_s: float = 600.0,
) -> list[tuple[int, int]]:
    n = len(msgs)
    raw_intervals: list[tuple[int, int]] = []
    for idx in anchors:
        lo = max(0, idx - pad_msgs)
        hi = min(n - 1, idx + pad_msgs)
        anchor_ts = msgs[idx].get("_sent_ts")
        if anchor_ts is None:
            anchor_ts = msgs[idx].get("sent_ts")
        if anchor_ts is not None:
            ts_val = float(anchor_ts)
            while lo > 0:
                prev_ts = msgs[lo - 1].get("_sent_ts", msgs[lo - 1].get("sent_ts"))
                if prev_ts is not None and (ts_val - float(prev_ts)) <= burst_s:
                    lo -= 1
                else:
                    break
            while hi < n - 1:
                next_ts = msgs[hi + 1].get("_sent_ts", msgs[hi + 1].get("sent_ts"))
                if next_ts is not None and (float(next_ts) - ts_val) <= burst_s:
                    hi += 1
                else:
                    break
        raw_intervals.append((lo, hi))
    raw_intervals.sort()
    merged: list[tuple[int, int]] = []
    for lo, hi in raw_intervals:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def _pack_window_messages(
    msgs: list[dict[str, Any]],
    *,
    task: str,
    max_chars: int,
    max_tokens: int,
    enforce_tokens: bool = True,
    tz: Any = None,
    media_labels_by_sha: dict[str, set[str]] | None = None,
) -> tuple[list[dict[str, Any]], bool, int]:
    receipt_anchor_count = 0

    def _fits(indices: list[int]) -> bool:
        if enforce_tokens:
            return (
                sum(_msg_char_cost(msgs[i]) for i in indices) <= max_chars
                and sum(_msg_token_cost(msgs[i]) for i in indices) <= max_tokens
            )
        t_text, _ = format_time_aware_transcript([msgs[i] for i in indices], tz=tz)
        return len(t_text) <= max_chars

    if task == "receipt":
        anchors = find_receipt_anchor_indices(msgs, media_labels_by_sha)
        receipt_anchor_count = len(anchors)
        if not anchors:
            return [], False, 0
        intervals = _build_receipt_intervals(msgs, anchors)
        selected_indices = [i for lo, hi in intervals for i in range(lo, hi + 1)]
        if not _fits(selected_indices):
            # Drop oldest merged receipt episodes first, keeping newer proof bursts intact.
            while len(intervals) > 1 and not _fits(selected_indices):
                intervals = intervals[1:]
                selected_indices = [i for lo, hi in intervals for i in range(lo, hi + 1)]
            if not _fits(selected_indices):
                anchor_set = set(anchors)
                kept = set(selected_indices)
                non_anchors = [i for i in selected_indices if i not in anchor_set]
                non_anchors.sort(
                    key=lambda i: (-min(abs(i - a) for a in anchors if a in kept), i)
                )
                for idx in non_anchors:
                    kept.remove(idx)
                    if _fits(sorted(kept)):
                        break
                selected_indices = sorted(kept)
            if not _fits(selected_indices) and len(selected_indices) > 1:
                for idx in list(selected_indices)[:-1]:
                    selected_indices.remove(idx)
                    if _fits(selected_indices):
                        break
        if len(selected_indices) == 1 and not _fits(selected_indices):
            only = msgs[selected_indices[0]]
            if enforce_tokens:
                selected_msgs = [
                    _trim_single_message(only, max_chars=max_chars, max_tokens=max_tokens)
                ]
            else:
                _, selected_msgs = _select_recent_contiguous_transcript(
                    [only], max_chars=max_chars, tz=tz
                )
        else:
            selected_msgs = [msgs[i] for i in selected_indices]
        truncated = len(selected_indices) < len(msgs) or (
            len(selected_msgs) == 1
            and selected_msgs[0].get("text") != msgs[selected_indices[0]].get("text")
        )
        return selected_msgs, truncated, receipt_anchor_count

    if enforce_tokens:
        # Contiguous recent suffix fitting both char and token budgets (for apple-fm-26).
        selected_indices = []
        used_chars = 0
        used_tokens = 0
        for idx in range(len(msgs) - 1, -1, -1):
            c_cost = _msg_char_cost(msgs[idx])
            t_cost = _msg_token_cost(msgs[idx])
            if used_chars + c_cost <= max_chars and used_tokens + t_cost <= max_tokens:
                selected_indices.append(idx)
                used_chars += c_cost
                used_tokens += t_cost
            else:
                break
        if selected_indices:
            selected_indices.reverse()
            selected_msgs = [msgs[i] for i in selected_indices]
            truncated = len(selected_indices) < len(msgs)
        else:
            selected_msgs = [
                _trim_single_message(msgs[-1], max_chars=max_chars, max_tokens=max_tokens)
            ]
            truncated = True
        return selected_msgs, truncated, 0

    _, selected_msgs = _select_recent_contiguous_transcript(
        msgs, max_chars=max_chars, tz=tz
    )
    truncated = len(selected_msgs) < len(msgs) or (
        len(selected_msgs) == 1 and len(msgs) == 1 and selected_msgs[0].get("text") != msgs[0].get("text")
    )
    return selected_msgs, truncated, 0


def _load_media_context_by_sha(
    enrich_conn: sqlite3.Connection | None,
    shas: set[str],
) -> tuple[dict[str, tuple[str, bool, str]], dict[str, set[str]]]:
    if enrich_conn is None or not shas:
        return {}, {}
    sorted_shas = sorted(shas)
    query_tasks = (*_MEDIA_CONTEXT_TASKS, "labels")
    placeholders_tasks = ",".join("?" for _ in query_tasks)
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
                (*query_tasks, *chunk),
            ).fetchall()
        )
    grouped = group_enrichments_by_sha(rows)
    face_names_by_sha = load_face_names_by_sha(enrich_conn, sorted_shas)
    out: dict[str, tuple[str, bool, str]] = {}
    labels_by_sha: dict[str, set[str]] = {}
    all_shas = sorted(set(grouped.keys()) | set(face_names_by_sha.keys()))
    for sha in all_shas:
        task_map = grouped.get(sha, {})
        face_names = face_names_by_sha.get(sha, {})
        parts: list[str] = []
        has_ocr = False
        best_ocr_text = ""
        for t in _MEDIA_CONTEXT_TASKS:
            entries = task_map.get(t) or []
            best_text = ""
            for entry in entries:
                cand = str(entry.get("text") or "").strip()
                if cand:
                    best_text = resolve_face_tokens_in_text(cand, face_names)
                    break
            if best_text:
                if t == "ocr":
                    has_ocr = True
                    best_ocr_text = best_text
                parts.append(f"[{t}] {best_text}")
        if face_names:
            people_names = sorted({n for n in face_names.values() if n})
            if people_names:
                parts.append(f"[people] {', '.join(people_names)}")
        if parts:
            out[sha] = (" | ".join(parts), has_ocr, best_ocr_text)
        label_entries = task_map.get("labels") or []
        label_set: set[str] = set()
        for entry in label_entries:
            label_set |= _extract_label_set(entry)
        if label_set:
            labels_by_sha[sha] = label_set
    return out, labels_by_sha


def _load_best_chat_profile_rows(
    enrich_conn: sqlite3.Connection | None,
) -> dict[str, dict[str, Any]]:
    if enrich_conn is None or not has_chat_profiles_table(enrich_conn):
        return {}
    rows = enrich_conn.execute(
        """
        SELECT chat_jid, engine, category, relevance, summary, entities_json,
               data_json, created_at, source_max_ts, source_sig
        FROM chat_profiles
        """
    ).fetchall()
    grouped: dict[str, list[sqlite3.Row]] = {}
    for r in rows:
        grouped.setdefault(str(r["chat_jid"]), []).append(r)
    profiles: dict[str, dict[str, Any]] = {}
    for cj, group in grouped.items():
        best = pick_best_enrichment_row(group, "profile_chat")
        if best is None:
            continue
        try:
            parsed_ent = json.loads(best["entities_json"] or "[]")
            entities = [str(e).strip() for e in parsed_ent if str(e).strip()] if isinstance(parsed_ent, list) else []
        except (TypeError, json.JSONDecodeError):
            entities = []
        data_obj: dict[str, Any] = {}
        raw_data = best["data_json"]
        if isinstance(raw_data, str) and raw_data.strip():
            try:
                parsed_data = json.loads(raw_data)
                if isinstance(parsed_data, dict):
                    data_obj = parsed_data
            except json.JSONDecodeError:
                data_obj = {}
        profiles[cj] = {
            "engine": str(best["engine"]),
            "category": str(best["category"]),
            "relevance": str(best["relevance"]),
            "summary": str(best["summary"] or ""),
            "entities": entities,
            "data_json": data_obj,
            "source_max_ts": _parse_source_max_ts(best["source_max_ts"]),
            "source_sig": str(best["source_sig"] or ""),
        }
    return profiles


def _load_best_chat_profiles(
    enrich_conn: sqlite3.Connection | None,
) -> dict[str, dict[str, Any]]:
    return {
        cj: {
            "category": p["category"],
            "relevance": p["relevance"],
            "summary": p["summary"],
            "entities": p["entities"],
        }
        for cj, p in _load_best_chat_profile_rows(enrich_conn).items()
    }


def _pick_preferred_cluster_engine(
    enrich_conn: sqlite3.Connection | None,
    requested_engine: str,
) -> str | None:
    if enrich_conn is None or not has_topic_clusters_table(enrich_conn):
        return None
    engines = [
        str(r["engine"])
        for r in enrich_conn.execute("SELECT DISTINCT engine FROM topic_clusters").fetchall()
        if r["engine"]
    ]
    if not engines:
        return None
    if requested_engine in engines:
        return requested_engine
    engines.sort(key=lambda e: preferred_engine_rank("cluster_topics", e))
    return engines[0]


def _load_topics_by_chat(
    enrich_conn: sqlite3.Connection | None,
    preferred_engine: str = DEFAULT_LLM_ENGINE,
) -> dict[str, list[dict[str, Any]]]:
    cluster_engine = _pick_preferred_cluster_engine(enrich_conn, preferred_engine)
    if enrich_conn is None or cluster_engine is None:
        return {}
    rows = enrich_conn.execute(
        """
        SELECT tc.topic_id, tc.name, tc.kind, tc.summary, tch.chat_jid, tch.role
        FROM topic_chats tch
        JOIN topic_clusters tc
          ON tc.topic_id = tch.topic_id AND tc.engine = tch.engine
        WHERE tch.engine = ?
        ORDER BY tc.topic_id, tch.chat_jid
        """,
        (cluster_engine,),
    ).fetchall()
    out: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        out.setdefault(str(r["chat_jid"]), []).append(
            {
                "topic_id": str(r["topic_id"]),
                "name": str(r["name"] or ""),
                "kind": str(r["kind"] or "other"),
                "role": str(r["role"] or ""),
                "summary": str(r["summary"] or ""),
            }
        )
    return out


def _vault_max_message_ts(reader: LayeredVaultReader) -> float | None:
    vault_max_ts: float | None = None
    for conn in (reader.overlay_conn, reader.main_conn):
        if conn is None:
            continue
        row = conn.execute(
            "SELECT MAX(sent_ts) AS mx FROM messages WHERE msg_type NOT IN (6, 10) AND sent_ts IS NOT NULL"
        ).fetchone()
        if row is not None and row["mx"] is not None:
            mx = float(row["mx"])
            if vault_max_ts is None or mx > vault_max_ts:
                vault_max_ts = mx
    return vault_max_ts


def vault_active_cutoff_ts(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    active_days: int | None = None,
) -> float | None:
    """Return vault_max_ts - active_days * 86400 when active_days > 0 and messages exist."""
    if active_days is None or int(active_days) <= 0:
        return None
    if not has_any_layer(vault_dir, overlay_dir):
        return None
    with LayeredVaultReader(vault_dir, overlay_dir=overlay_dir) as reader:
        vault_max_ts = _vault_max_message_ts(reader)
    if vault_max_ts is None:
        return None
    return vault_max_ts - (float(active_days) * 86400.0)


def _should_gate_thread_chat(
    profile: dict[str, Any] | None,
    *,
    task: str,
    chat_jid: str | None,
    include_low: bool,
) -> bool:
    if chat_jid is not None or include_low or profile is None:
        return False
    rel = str(profile.get("relevance") or "").lower()
    cat = str(profile.get("category") or "").lower()
    if rel in ("noise", "low"):
        return True
    if cat == "broadcast_info" and task in ("actions", "receipt"):
        return True
    return False


def pending_thread_windows(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    task: str,
    engine: str,
    window: str = "month",
    window_key: str | None = None,
    chat_jid: str | None = None,
    active_days: int | None = None,
    newest_first: bool = True,
    limit: int | None = None,
    max_chars: int | None = None,
    max_tokens: int | None = None,
    refresh: bool = False,
    include_low: bool = False,
    tz: Any = None,
) -> list[dict[str, Any]]:
    """Derive pending (chat_jid, window_key) thread-enrichment payloads read-only across layers."""
    if window not in ("month", "day"):
        raise ValueError(f"Unsupported window: {window!r}")
    if not has_any_layer(vault_dir, overlay_dir):
        return []
    is_llm_engine = engine in LLM_ENGINE_MODELS
    eff_max_chars = (
        max_chars
        if max_chars is not None
        else (DEFAULT_LLM_THREAD_MAX_CHARS if is_llm_engine else DEFAULT_THREAD_MAX_CHARS)
    )
    enforce_tokens = not is_llm_engine
    eff_max_tokens = (
        max_tokens
        if max_tokens is not None
        else max(1, (eff_max_chars * DEFAULT_THREAD_MAX_TOKENS) // DEFAULT_THREAD_MAX_CHARS)
    )
    eff_tz = tz if tz is not None else datetime.now().astimezone().tzinfo

    with LayeredVaultReader(vault_dir, overlay_dir=overlay_dir) as reader:
        existing_by_cw: dict[tuple[str, str], sqlite3.Row] = {}
        if not refresh and reader.enrich_conn is not None and has_thread_enrich_table(reader.enrich_conn):
            where = ["task = ?", "engine = ?"]
            params: list[Any] = [task, engine]
            if chat_jid:
                where.append("chat_jid = ?")
                params.append(chat_jid)
            if window_key:
                where.append("window_key = ?")
                params.append(window_key)
            for r in reader.enrich_conn.execute(
                f"SELECT chat_jid, window_key, source_max_ts, source_sig FROM thread_enrichments WHERE {' AND '.join(where)}",
                params,
            ).fetchall():
                existing_by_cw[(str(r["chat_jid"]), str(r["window_key"]))] = r

        chat_profiles = _load_best_chat_profiles(reader.enrich_conn)
        topics_by_chat = _load_topics_by_chat(reader.enrich_conn, preferred_engine=engine)
        eff_active_days = int(active_days) if active_days is not None and int(active_days) > 0 else None
        vault_max_ts = _vault_max_message_ts(reader) if eff_active_days is not None else None
        cutoff_ts = (
            vault_max_ts - (float(eff_active_days) * 86400.0)
            if eff_active_days is not None and vault_max_ts is not None
            else None
        )

        chat_names: dict[str, str] = {}
        chat_types: dict[str, str] = {}
        msg_sql_where = ["sent_ts IS NOT NULL", "msg_type NOT IN (6, 10)"]
        msg_params: list[Any] = []
        if chat_jid:
            msg_sql_where.append("chat_jid = ?")
            msg_params.append(chat_jid)
        msg_sql = (
            "SELECT chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name, "
            "text, caption, link_title, quoted_stanza_id, quoted_preview, "
            "media_sha256, media_mime, media_filename, media_duration_s "
            f"FROM messages WHERE {' AND '.join(msg_sql_where)}"
        )

        # Dedupe (chat_jid, stanza_id) across live + main: main wins, borrowing live media fields.
        deduped: dict[tuple[str, str], dict[str, Any]] = {}

        def _load_layer(conn: sqlite3.Connection | None, *, is_main: bool) -> None:
            if conn is None:
                return
            for cr in conn.execute("SELECT chat_jid, display_name, chat_type FROM chats").fetchall():
                cj = str(cr["chat_jid"])
                dn = str(cr["display_name"] or "").strip()
                ct = str(cr["chat_type"] or "").strip()
                if dn and (is_main or cj not in chat_names):
                    chat_names[cj] = dn
                if ct and (is_main or cj not in chat_types):
                    chat_types[cj] = ct
            for mr in conn.execute(msg_sql, msg_params).fetchall():
                ts_val = mr["sent_ts"]
                if ts_val is None:
                    continue
                cj = str(mr["chat_jid"])
                if _should_gate_thread_chat(
                    chat_profiles.get(cj),
                    task=task,
                    chat_jid=chat_jid,
                    include_low=include_low,
                ):
                    continue
                stz = str(mr["stanza_id"] or "")
                wkey = window_key_for_ts(ts_val, window=window)
                if window_key and wkey != window_key:
                    continue
                key = (cj, stz)
                row = dict(mr)
                row["_window_key"] = wkey
                prev = deduped.get(key)
                if prev is None:
                    deduped[key] = row
                elif is_main:
                    for col in ("media_sha256", "media_mime", "media_filename", "media_duration_s"):
                        if not row.get(col) and prev.get(col):
                            row[col] = prev[col]
                    deduped[key] = row

        _load_layer(reader.overlay_conn, is_main=False)
        _load_layer(reader.main_conn, is_main=True)

        if not deduped:
            return []

        media_shas = {str(r["media_sha256"]) for r in deduped.values() if r.get("media_sha256")}
        media_ctx, media_labels_by_sha = _load_media_context_by_sha(reader.enrich_conn, media_shas)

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
            media_text, has_ocr, ocr_text = media_ctx.get(sha, ("", False, ""))
            mime = str(r.get("media_mime") or "").strip().lower()
            if not msg_text and not media_text and mime != "application/pdf":
                continue

            sender = _resolve_sender_label(r, cj, resolver)
            ts_num = float(r["sent_ts"])
            grouped.setdefault((cj, wkey), []).append(
                {
                    "_sent_ts": ts_num,
                    "sent_ts": ts_num,
                    "stanza_id": str(r["stanza_id"] or ""),
                    "ts": _fmt_msg_ts(ts_num),
                    "sender": sender,
                    "text": msg_text,
                    "caption": str(r.get("caption") or "").strip(),
                    "media_text": media_text,
                    "quoted_stanza_id": r.get("quoted_stanza_id"),
                    "quoted_preview": r.get("quoted_preview"),
                    "media_sha256": sha,
                    "media_mime": r.get("media_mime"),
                    "media_filename": r.get("media_filename"),
                    "media_duration_s": r.get("media_duration_s"),
                    "_has_ocr": has_ocr,
                    "_ocr_text": ocr_text,
                }
            )

        if cutoff_ts is not None:
            grouped = {
                kw: msgs
                for kw, msgs in grouped.items()
                if max(m["_sent_ts"] for m in msgs) >= cutoff_ts
            }
        if not grouped:
            return []

        ordered_keys = sorted(
            grouped.keys(),
            key=lambda kw: (kw[1], max(m["_sent_ts"] for m in grouped[kw]), kw[0]),
            reverse=newest_first,
        )

        payloads: list[dict[str, Any]] = []
        for cj, wkey in ordered_keys:
            if limit is not None and limit >= 0 and len(payloads) >= limit:
                break
            msgs = sorted(grouped[(cj, wkey)], key=lambda m: (m["_sent_ts"], m["stanza_id"]))
            window_msg_count = len(msgs)
            window_max_ts = max(m["_sent_ts"] for m in msgs)
            window_media_text_count = sum(1 for m in msgs if m.get("media_text"))
            stanza_ids = {m["stanza_id"] for m in msgs if m.get("stanza_id")}
            max_annot_updated_at, user_notes = _window_annotations_info(
                reader.enrich_conn, cj, wkey, stanza_ids
            )
            anchor_stanza_ids = (
                [
                    msgs[i]["stanza_id"]
                    for i in find_receipt_anchor_indices(msgs, media_labels_by_sha)
                ]
                if task == "receipt"
                else None
            )
            source_sig = thread_window_source_sig(
                window_msg_count,
                window_max_ts,
                window_media_text_count,
                max_annot_updated_at,
                task=task,
                anchor_stanza_ids=anchor_stanza_ids,
            )
            if not refresh:
                existing = existing_by_cw.get((cj, wkey))
                if existing is not None and not is_enrichment_stale(existing, window_max_ts, source_sig):
                    continue

            window_start = msgs[0]["ts"]
            window_end = msgs[-1]["ts"]
            packed_rich, truncated, receipt_anchor_count = _pack_window_messages(
                msgs,
                task=task,
                max_chars=eff_max_chars,
                max_tokens=eff_max_tokens,
                enforce_tokens=enforce_tokens,
                tz=eff_tz,
                media_labels_by_sha=media_labels_by_sha,
            )
            transcript, ref_map = format_time_aware_transcript(packed_rich, tz=eff_tz)
            packed_compat = [
                {
                    "stanza_id": m["stanza_id"],
                    "ts": m["ts"],
                    "sender": m["sender"],
                    "text": m["text"],
                    "media_text": m["media_text"],
                }
                for m in packed_rich
            ]
            tz_label = datetime.fromtimestamp(msgs[-1]["_sent_ts"], tz=eff_tz).tzname() or str(eff_tz)
            payload: dict[str, Any] = {
                "chat_jid": cj,
                "window_key": wkey,
                "chat_name": chat_names.get(cj, cj),
                "chat_type": chat_types.get(cj, "group" if cj.endswith("@g.us") else "dm"),
                "task": task,
                "engine": engine,
                "lang_hint": "auto",
                "timezone": tz_label,
                "chat_profile": chat_profiles.get(cj),
                "topics": topics_by_chat.get(cj, []),
                "transcript": transcript,
                "ref_map": ref_map,
                "receipt_anchor_count": receipt_anchor_count,
                "messages": packed_compat,
                "window_start": window_start,
                "window_end": window_end,
                "message_count": len(packed_compat),
                "total_messages": len(msgs),
                "truncated": truncated,
                "_source_max_ts": window_max_ts,
                "_source_sig": source_sig,
            }
            if user_notes:
                payload["user_notes"] = user_notes
            payloads.append(payload)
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


def collect_merged_blobs(
    vault_dir: Path,
    *,
    mime_prefixes: tuple[str, ...],
    chat_jid: str | None = None,
    overlay_dir: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Merge disk-present media blobs across base vault and live desktop overlay."""
    odir = resolve_overlay_dir(vault_dir, overlay_dir)
    merged = _collect_blobs_from_db(vault_dir, mime_prefixes=mime_prefixes, chat_jid=chat_jid)
    for sha, info in _collect_blobs_from_db(odir, mime_prefixes=mime_prefixes, chat_jid=chat_jid).items():
        existing = merged.get(sha)
        if existing is None:
            merged[sha] = info
        elif info["latest_ts"] > existing["latest_ts"]:
            existing["latest_ts"] = info["latest_ts"]
    return merged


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
    min_ts: float | None = None,
) -> list[dict[str, Any]]:
    """Derive pending blobs by LEFT JOIN logic: missing at least one requested (task, engine)."""
    merged = collect_merged_blobs(
        vault_dir,
        mime_prefixes=mime_prefixes,
        chat_jid=chat_jid,
        overlay_dir=overlay_dir,
    )

    if not merged:
        return []

    done_by_sha: dict[str, set[str]] = {}
    data_by_sha_task: dict[tuple[str, str], str | None] = {}
    vlm_faces_map: dict[str, dict[str, Any]] = {}
    is_vlm = engine in VLM_ENGINE_MODELS
    if has_enrich_db(vault_dir):
        econn = connect_enrich(vault_dir, readonly=True)
        try:
            placeholders = ",".join("?" for _ in tasks)
            if is_vlm:
                query = (
                    f"SELECT sha256, task, data_json FROM media_enrichments "
                    f"WHERE engine = ? AND task IN ({placeholders})"
                )
            else:
                query = (
                    f"SELECT sha256, task FROM media_enrichments "
                    f"WHERE engine = ? AND task IN ({placeholders})"
                )
            for r in econn.execute(query, (engine, *tasks)).fetchall():
                sha_str = str(r["sha256"])
                task_str = str(r["task"])
                done_by_sha.setdefault(sha_str, set()).add(task_str)
                if is_vlm:
                    data_by_sha_task[(sha_str, task_str)] = r["data_json"]
            if is_vlm:
                complete_media_shas = [
                    sha
                    for sha, info in merged.items()
                    if (min_ts is None or (info["latest_ts"] or 0.0) >= min_ts)
                    and all(t in done_by_sha.get(sha, set()) for t in tasks)
                ]
                if complete_media_shas:
                    vlm_faces_map = select_vlm_faces_by_sha(econn, complete_media_shas)
        finally:
            econn.close()

    wanted = set(tasks)
    items: list[dict[str, Any]] = []
    for sha, info in merged.items():
        if min_ts is not None and (info["latest_ts"] or 0.0) < min_ts:
            continue
        done_tasks = done_by_sha.get(sha, set())
        missing = [t for t in tasks if t not in done_tasks]
        if is_vlm and not missing and sha in vlm_faces_map:
            finfo = vlm_faces_map[sha]
            cur_engine = finfo["face_engine"]
            cur_indices = set(finfo["face_indices"])
            for t in tasks:
                raw_data = data_by_sha_task.get((sha, t))
                stored_indices: set[int] = set()
                if raw_data:
                    try:
                        parsed = json.loads(raw_data)
                    except (TypeError, json.JSONDecodeError):
                        parsed = None
                    if isinstance(parsed, dict) and parsed.get("face_engine") == cur_engine:
                        raw_idxs = parsed.get("face_indices")
                        if isinstance(raw_idxs, list):
                            stored_indices = {
                                int(x) for x in raw_idxs if isinstance(x, (int, float))
                            }
                if cur_indices - stored_indices:
                    missing.append(t)
        if not missing:
            continue
        item = dict(info)
        item["tasks"] = missing if len(wanted) > 1 else list(tasks)
        items.append(item)

    items.sort(key=lambda x: (x["latest_ts"], x["sha256"]), reverse=newest_first)
    if limit is not None and limit >= 0:
        items = items[:limit]
    return items


def _adapter_file(filename: str) -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "wa_vault" / "adapters" / filename
        if bundled.exists():
            return bundled
    return Path(__file__).resolve().parent / "adapters" / filename


def _apple_adapter_source() -> Path:
    return _adapter_file("apple_enrich.swift")


def _whisper_adapter_script() -> Path:
    return _adapter_file("mlx_whisper_adapter.py")


def _vlm_adapter_script() -> Path:
    return _adapter_file("mlx_vlm_adapter.py")


def _llm_adapter_script() -> Path:
    return _adapter_file("mlx_llm_adapter.py")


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
    target = bin_path if bin_path is not None else default_apple_bin_path()
    if target.is_file() and os.access(target, os.X_OK):
        if not src.is_file() or target.stat().st_mtime >= src.stat().st_mtime:
            return target
    if not src.is_file():
        raise FileNotFoundError(f"Missing Swift adapter source: {src}")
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


def _mlx_python_candidates(env_var: str) -> list[str]:
    """Return deduplicated executable Python interpreters suitable for MLX probes."""
    raw_candidates: list[str] = []
    env_py = os.environ.get(env_var, "").strip()
    if env_py:
        raw_candidates.append(str(Path(env_py).expanduser()))
    shared_env_py = os.environ.get("WA_VAULT_MLX_PYTHON", "").strip()
    if shared_env_py:
        raw_candidates.append(str(Path(shared_env_py).expanduser()))
    # In a PyInstaller .app bundle sys.executable is the GUI binary, not Python;
    # invoking it with `-c` ignores unknown flags and starts a hanging app copy.
    if not getattr(sys, "frozen", False):
        raw_candidates.append(sys.executable)
    raw_candidates.append(str(Path.home() / "mlx-bench-venv" / "bin" / "python"))
    which_py3 = shutil.which("python3")
    if which_py3:
        raw_candidates.append(which_py3)
    # GUI .app launches via LaunchServices omit Homebrew directories from PATH.
    raw_candidates.extend(
        (
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/usr/bin/python3",
        )
    )
    # Scan versioned Homebrew interpreters (newest minor first) so default python3
    # formula bumps (e.g. 3.14 -> 3.15) never hide existing MLX site-packages.
    for bin_dir in (Path("/opt/homebrew/bin"), Path("/usr/local/bin")):
        if not bin_dir.is_dir():
            continue
        versioned: list[tuple[int, str]] = []
        try:
            for entry in bin_dir.iterdir():
                m = re.fullmatch(r"python3\.(\d+)", entry.name)
                if m:
                    versioned.append((int(m.group(1)), str(entry)))
        except OSError:
            continue
        for _, path_str in sorted(versioned, key=lambda item: item[0], reverse=True):
            raw_candidates.append(path_str)

    # Deduplicate by logical path, NOT realpath: venv/bin/python is a symlink to
    # the base interpreter, yet Python selects site-packages from argv[0].
    seen_paths: set[str] = set()
    candidates: list[str] = []
    for cand in raw_candidates:
        if not cand:
            continue
        p = Path(cand)
        if not (p.is_file() and os.access(p, os.X_OK)):
            continue
        norm = os.path.abspath(str(p))
        if norm in seen_paths:
            continue
        seen_paths.add(norm)
        candidates.append(norm)
    return candidates


def _probe_python_imports(
    py_candidates: list[str],
    import_stmt: str,
    *,
    timeout: int = 15,
) -> str | None:
    """Return the first candidate Python that can import required offline MLX modules."""
    probe_env = os.environ.copy()
    probe_env.update(
        {
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
            "KMP_DUPLICATE_LIB_OK": "TRUE",
        }
    )
    for cand in py_candidates:
        try:
            chk = subprocess.run(
                [cand, "-c", import_stmt],
                capture_output=True,
                text=True,
                timeout=timeout,
                env=probe_env,
            )
        except (subprocess.TimeoutExpired, OSError):
            continue
        if chk.returncode == 0:
            return cand
    return None


def find_mlx_whisper_runtime() -> tuple[str, str] | None:
    """Locate offline Python executable with mlx_whisper + cached whisper-large-v3-turbo snapshot."""
    chosen_py = _probe_python_imports(
        _mlx_python_candidates("WA_VAULT_WHISPER_PYTHON"),
        "import mlx_whisper",
    )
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

    chosen_py = _probe_python_imports(
        _mlx_python_candidates("WA_VAULT_VLM_PYTHON"),
        "import mlx_vlm, PIL",
    )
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


def _is_valid_mlx_model_dir(path: Path) -> bool:
    return path.is_dir() and (path / "config.json").is_file() and any(path.glob("*.safetensors"))


def find_mlx_llm_runtime(engine: str) -> tuple[str, str] | None:
    """Locate offline Python executable with mlx_lm and local/cached LLM model directory."""
    model_spec = LLM_ENGINE_MODELS.get(engine)
    if not model_spec:
        return None
    local_name, hf_repo = model_spec

    chosen_py = _probe_python_imports(
        _mlx_python_candidates("WA_VAULT_LLM_PYTHON"),
        "import mlx_lm",
    )
    if not chosen_py:
        return None

    env_model = os.environ.get("WA_VAULT_LLM_MODEL", "").strip()
    if env_model:
        env_path = Path(env_model).expanduser()
        if env_path.is_dir():
            return chosen_py, str(env_path)

    home = Path.home()
    for local_dir in (
        home / "models" / "llm-mlx" / "mlx-models" / local_name,
        home / "models" / "llm-mlx" / "exo" / local_name,
    ):
        if _is_valid_mlx_model_dir(local_dir):
            return chosen_py, str(local_dir)

    snaps = home / ".cache" / "huggingface" / "hub" / hf_repo / "snapshots"
    if snaps.is_dir():
        for snap in sorted(snaps.iterdir()):
            if _is_valid_mlx_model_dir(snap):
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
    if engine in LLM_ENGINE_MODELS:
        rt = find_mlx_llm_runtime(engine)
        if rt is None:
            raise RuntimeError(
                f"Offline mlx_lm or cached model snapshot for {engine} not found."
            )
        py_exe, model_dir = rt
        env = {
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
            "KMP_DUPLICATE_LIB_OK": "TRUE",
        }
        return (
            [py_exe, str(_llm_adapter_script()), "--engine-id", engine, "--model-path", model_dir],
            env,
            (),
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


def _terminate_adapter_proc(proc: subprocess.Popen[str], grace_s: float = 2.0) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=grace_s)
    except subprocess.TimeoutExpired:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=grace_s)
            except subprocess.TimeoutExpired:
                pass


def _invoke_adapter(
    exec_runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]],
    cmd: list[str],
    requests: list[dict[str, Any]],
    *,
    extra_env: dict[str, str] | None = None,
    on_result: Callable[[dict[str, Any]], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Forward should_stop only to default run_jsonl_adapter so legacy mock runners stay valid."""
    if exec_runner is run_jsonl_adapter and should_stop is not None:
        if on_result is not None:
            return run_jsonl_adapter(
                cmd, requests, extra_env=extra_env, on_result=on_result, should_stop=should_stop
            )
        return run_jsonl_adapter(cmd, requests, extra_env=extra_env, should_stop=should_stop)
    if on_result is not None:
        return exec_runner(cmd, requests, extra_env=extra_env, on_result=on_result)
    return exec_runner(cmd, requests, extra_env=extra_env)


def run_jsonl_adapter(
    cmd: list[str],
    requests: list[dict[str, Any]],
    *,
    extra_env: dict[str, str] | None = None,
    on_result: Callable[[dict[str, Any]], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Spawn a stateless JSONL adapter, stream requests on stdin, collect results/errors."""
    if not requests:
        return [], []
    if should_stop is not None and should_stop():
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
    stderr_tail: deque[str] = deque(maxlen=40)
    stdin_errors: list[dict[str, Any]] = []
    done_evt = threading.Event()
    stop_triggered = threading.Event()

    def _check_stop() -> bool:
        if stop_triggered.is_set():
            return True
        if should_stop is not None and should_stop():
            stop_triggered.set()
            return True
        return False

    def _watchdog() -> None:
        while not done_evt.wait(timeout=0.1):
            if _check_stop():
                _terminate_adapter_proc(proc, grace_s=2.0)
                return

    def _feed_stdin() -> None:
        try:
            for req in requests:
                if _check_stop():
                    break
                proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
            if not _check_stop():
                proc.stdin.flush()
        except (BrokenPipeError, ValueError):
            # Adapter exited or stopped early; status / stderr handled below.
            pass
        except OSError as exc:
            if not _check_stop():
                stdin_errors.append({"error": f"Failed writing stdin to adapter: {exc}"})
        finally:
            try:
                proc.stdin.close()
            except (OSError, ValueError):
                pass

    def _drain_stderr() -> None:
        try:
            for err_line in proc.stderr:
                stderr_tail.append(err_line)
        except OSError:
            pass

    writer_thread = threading.Thread(target=_feed_stdin, daemon=True)
    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    watchdog_thread: threading.Thread | None = None
    writer_thread.start()
    stderr_thread.start()
    if should_stop is not None:
        watchdog_thread = threading.Thread(target=_watchdog, daemon=True)
        watchdog_thread.start()

    try:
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
            if _check_stop():
                break
        # Stop watchdog before terminating or reaping proc so it never touches a reaped PID.
        done_evt.set()
        if watchdog_thread is not None:
            watchdog_thread.join(timeout=3.0)
        if _check_stop():
            _terminate_adapter_proc(proc, grace_s=2.0)
        rc = proc.wait()
        writer_thread.join(timeout=5)
        stderr_thread.join(timeout=5)
        was_stopped = stop_triggered.is_set()
        if not was_stopped:
            errors.extend(stdin_errors)
            if rc != 0:
                err_text = "".join(stderr_tail).strip()[-500:]
                errors.append({"error": f"Adapter exited with code {rc}", "stderr": err_text})
    finally:
        done_evt.set()
        if watchdog_thread is not None:
            watchdog_thread.join(timeout=3.0)
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        writer_thread.join(timeout=2)
        stderr_thread.join(timeout=2)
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
    min_ts: float | None = None,
    should_stop: Callable[[], bool] | None = None,
    adapter_runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run one or more local enrichment engines on pending vault media blobs."""
    t0 = time.monotonic()
    init_enrich_db(vault_dir)
    selected_engines = engines if engines else list(DEFAULT_ENGINE_ORDER)
    runner = adapter_runner or run_jsonl_adapter
    stopped_early = False

    summary: dict[str, Any] = {
        "vault_dir": str(vault_dir),
        "engines": {},
        "total_written": 0,
        "total_errors": 0,
    }

    econn = connect_enrich(vault_dir, readonly=False)
    try:
        for engine in selected_engines:
            if should_stop is not None and should_stop():
                stopped_early = True
                break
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
                    min_ts=min_ts,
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
                    min_ts=min_ts,
                )
            skipped_count = sum(skip_reasons.values())
            if progress_cb:
                progress_cb(
                    f"[{engine}] tasks={list(eff_tasks)} pending={len(todo)} skipped={skipped_count}"
                )

            vlm_faces_by_sha: dict[str, dict[str, Any]] = {}
            if engine in VLM_ENGINE_MODELS and todo:
                media_shas = [str(item["sha256"]) for item in todo]
                if media_shas:
                    vlm_faces_by_sha = select_vlm_faces_by_sha(econn, media_shas)

            written = 0
            pending_commit = 0

            def _save(obj: dict[str, Any]) -> None:
                nonlocal written, pending_commit
                sha_key = str(obj.get("sha256") or "").strip()
                if not obj.get("error") and sha_key in vlm_faces_by_sha:
                    finfo = vlm_faces_by_sha[sha_key]
                    obj = dict(obj)
                    obj["text"] = canonicalize_vlm_face_tags(
                        str(obj.get("text") or ""),
                        finfo["faces"],
                    )
                    raw_data = obj.get("data_json")
                    if isinstance(raw_data, str):
                        try:
                            data_obj = json.loads(raw_data)
                        except (TypeError, json.JSONDecodeError):
                            data_obj = {}
                    elif isinstance(raw_data, dict):
                        data_obj = dict(raw_data)
                    else:
                        data_obj = {}
                    if not isinstance(data_obj, dict):
                        data_obj = {}
                    data_obj["face_engine"] = finfo["face_engine"]
                    data_obj["face_indices"] = list(finfo["face_indices"])
                    obj["data_json"] = data_obj
                if upsert_enrichment(econn, obj):
                    written += 1
                    pending_commit += 1
                    if pending_commit >= batch_commit:
                        econn.commit()
                        pending_commit = 0

            reqs: list[dict[str, Any]] = []
            for item in todo:
                req: dict[str, Any] = {
                    "sha256": item["sha256"],
                    "path": item["path"],
                    "mime": item["mime"],
                    "tasks": item["tasks"],
                    "lang_hint": "auto",
                }
                finfo = vlm_faces_by_sha.get(str(item["sha256"]))
                if finfo is not None:
                    req["faces"] = finfo["faces"]
                    req["total_faces"] = finfo["total_faces"]
                reqs.append(req)
            _, errs = _invoke_adapter(
                runner, cmd, reqs, extra_env=extra_env, on_result=_save, should_stop=should_stop
            )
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
            if should_stop is not None and should_stop():
                stopped_early = True
                break
    finally:
        econn.close()

    if stopped_early:
        summary["stopped_early"] = True
    summary["elapsed_s"] = round(time.monotonic() - t0, 2)
    return summary


def _filter_thread_tasks_for_engine(engine: str, requested_tasks: list[str] | None) -> tuple[str, ...]:
    if engine in LLM_ENGINE_MODELS:
        supported = THREAD_TASKS
    else:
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
    active_days: int | None = None,
    newest_first: bool = True,
    limit: int | None = None,
    max_chars: int | None = None,
    max_tokens: int | None = None,
    refresh: bool = False,
    include_low: bool = False,
    tz: Any = None,
    runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    batch_commit: int = 10,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Run local-only thread-window enrichment (minutes/actions/receipt) into enrich.sqlite."""
    t0 = time.monotonic()
    db_path = init_enrich_db(vault_dir)
    selected_engines = engines if engines else list(DEFAULT_THREAD_ENGINE_ORDER)
    exec_runner = runner or run_jsonl_adapter
    stopped_early = False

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
            if should_stop is not None and should_stop():
                stopped_early = True
                break
            eff_tasks = _filter_thread_tasks_for_engine(engine, tasks)
            if not eff_tasks:
                continue
            is_llm_engine = engine in LLM_ENGINE_MODELS
            eff_max_chars = (
                max_chars
                if max_chars is not None
                else (DEFAULT_LLM_THREAD_MAX_CHARS if is_llm_engine else DEFAULT_THREAD_MAX_CHARS)
            )
            if runner is None:
                try:
                    cmd, extra_env, _ = resolve_adapter_command(engine)
                except Exception as exc:
                    summary["engines"][engine] = {
                        "tasks": list(eff_tasks),
                        "pending": 0,
                        "skipped_no_anchors": 0,
                        "written": 0,
                        "errors": 1,
                        "error_detail": str(exc),
                    }
                    summary["total_errors"] += 1
                    if progress_cb:
                        progress_cb(f"[{engine}] skipped: {exc}")
                    continue
            else:
                cmd, extra_env = [engine], {}

            eng_pending = 0
            eng_skipped_no_anchors = 0
            eng_written = 0
            eng_errors: list[dict[str, Any]] = []
            pending_commit = 0

            for task in eff_tasks:
                if should_stop is not None and should_stop():
                    if pending_commit > 0:
                        econn.commit()
                        pending_commit = 0
                    stopped_early = True
                    break
                reqs = pending_thread_windows(
                    vault_dir,
                    overlay_dir=overlay_dir,
                    task=task,
                    engine=engine,
                    window=window,
                    window_key=window_key,
                    chat_jid=chat_jid,
                    active_days=active_days,
                    newest_first=newest_first,
                    limit=limit,
                    max_chars=eff_max_chars,
                    max_tokens=max_tokens,
                    refresh=refresh,
                    include_low=include_low,
                    tz=tz,
                )
                eng_pending += len(reqs)
                if progress_cb:
                    progress_cb(f"[{engine}] task={task} pending={len(reqs)}")
                if not reqs:
                    continue

                llm_reqs: list[dict[str, Any]] = []
                for r in reqs:
                    if task == "receipt" and r.get("receipt_anchor_count", 0) == 0:
                        empty_row = {
                            "chat_jid": r["chat_jid"],
                            "window_key": r["window_key"],
                            "task": "receipt",
                            "engine": engine,
                            "lang": "en",
                            "text": "",
                            "data_json": {
                                "receipts": [],
                                "skipped_reason": "no_receipt_anchors",
                                "window_start": r["window_start"],
                                "window_end": r["window_end"],
                                "message_count": r["message_count"],
                                "total_messages": r["total_messages"],
                                "truncated": r["truncated"],
                            },
                            "elapsed_ms": 0,
                            "source_max_ts": r["_source_max_ts"],
                            "source_sig": r["_source_sig"],
                        }
                        if upsert_thread_enrichment(econn, empty_row):
                            eng_skipped_no_anchors += 1
                            eng_written += 1
                            pending_commit += 1
                            if pending_commit >= batch_commit:
                                econn.commit()
                                pending_commit = 0
                    else:
                        llm_reqs.append(r)

                if pending_commit > 0 and not llm_reqs:
                    econn.commit()
                    pending_commit = 0
                if not llm_reqs:
                    continue
                if should_stop is not None and should_stop():
                    if pending_commit > 0:
                        econn.commit()
                        pending_commit = 0
                    stopped_early = True
                    break

                meta_by_key = {
                    (r["chat_jid"], r["window_key"], r["task"]): r
                    for r in llm_reqs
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
                        merged_obj["source_max_ts"] = meta["_source_max_ts"]
                        merged_obj["source_sig"] = meta["_source_sig"]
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

                _, errs = _invoke_adapter(
                    exec_runner,
                    cmd,
                    llm_reqs,
                    extra_env=extra_env,
                    on_result=_save,
                    should_stop=should_stop,
                )
                if pending_commit > 0:
                    econn.commit()
                    pending_commit = 0
                eng_errors.extend(errs)
                if should_stop is not None and should_stop():
                    stopped_early = True
                    break

            err_count = len(eng_errors)
            summary["engines"][engine] = {
                "tasks": list(eff_tasks),
                "pending": eng_pending,
                "skipped_no_anchors": eng_skipped_no_anchors,
                "written": eng_written,
                "errors": err_count,
                "sample_errors": eng_errors[:3] if eng_errors else [],
            }
            summary["total_written"] += eng_written
            summary["total_errors"] += err_count
            if stopped_early:
                break
    finally:
        econn.close()
        if db_path.is_file():
            chmod_private(db_path)

    if stopped_early:
        summary["stopped_early"] = True
    summary["elapsed_s"] = round(time.monotonic() - t0, 2)
    return summary


def _format_duration_compact(seconds: float) -> str:
    sec = max(0, int(round(seconds)))
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m"
    if sec < 86400:
        h, rem = divmod(sec, 3600)
        m = rem // 60
        return f"{h}h {m}m" if m else f"{h}h"
    d, rem = divmod(sec, 86400)
    h = rem // 3600
    return f"{d}d {h}h" if h else f"{d}d"


def _clean_single_line(val: str) -> str:
    return " / ".join(ln.strip() for ln in str(val or "").splitlines() if ln.strip())


def _clean_preview(val: str, max_len: int = 80) -> str:
    collapsed = " ".join(str(val or "").split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max(0, max_len - 3)].rstrip() + "..."


def _media_placeholder(msg: dict[str, Any]) -> str:
    mime = str(msg.get("media_mime") or "").strip().lower()
    if not mime:
        return ""
    dur = msg.get("media_duration_s")
    fname = str(msg.get("media_filename") or "").strip()
    if mime.startswith("image/"):
        return "[image attached]"
    if mime.startswith("audio/"):
        if isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur > 0:
            return f"[audio {_format_duration_compact(float(dur))} attached]"
        return "[audio attached]"
    if mime.startswith("video/"):
        if isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur > 0:
            return f"[video {_format_duration_compact(float(dur))} attached]"
        return "[video attached]"
    if mime == "application/pdf":
        return f"[pdf attached: {fname}]" if fname else "[pdf attached]"
    if fname:
        return f"[document attached: {fname}]"
    return f"[attachment: {mime}]"


def _has_transcript_content(msg: dict[str, Any]) -> bool:
    return bool(
        str(msg.get("text") or "").strip()
        or str(msg.get("media_text") or "").strip()
        or str(msg.get("media_mime") or "").strip()
    )


def format_time_aware_transcript(
    messages: list[dict[str, Any]],
    *,
    tz: Any = None,
    gap_divider_s: int = 7200,
) -> tuple[str, dict[str, str]]:
    """Format chronological messages with local timestamps, episode gaps, and reply refs."""
    eff_tz = tz if tz is not None else datetime.now().astimezone().tzinfo
    sortable = [m for m in messages if m.get("sent_ts") is not None]
    sortable.sort(key=lambda m: (float(m["sent_ts"]), str(m.get("stanza_id") or "")))

    lines: list[str] = []
    ref_map: dict[str, str] = {}
    stanza_to_ref: dict[str, str] = {}
    prev_ts: float | None = None

    for msg in sortable:
        text = _clean_single_line(msg.get("text") or "")
        media_text = _clean_single_line(msg.get("media_text") or "")
        body_parts: list[str] = []
        if text:
            body_parts.append(text)
        if media_text:
            body_parts.append(media_text)
        elif msg.get("media_mime"):
            ph = _media_placeholder(msg)
            if ph:
                body_parts.append(ph)
        if not body_parts:
            continue

        ts_val = float(msg["sent_ts"])
        delta = (ts_val - prev_ts) if prev_ts is not None else None
        had_gap = False
        if delta is not None and delta >= gap_divider_s:
            lines.append(f"--- [gap: {_format_duration_compact(delta)}] ---")
            had_gap = True

        ref_id = f"M{len(ref_map) + 1}"
        stanza_id = str(msg.get("stanza_id") or "")
        ref_map[ref_id] = stanza_id
        if stanza_id:
            stanza_to_ref[stanza_id] = ref_id

        dt_local = datetime.fromtimestamp(ts_val, tz=eff_tz)
        ts_part = dt_local.strftime("%Y-%m-%d %a %H:%M:%S")
        delta_part = (
            f" (+{_format_duration_compact(delta)})"
            if delta is not None and not had_gap and 0 <= delta < gap_divider_s
            else ""
        )
        sender = " ".join(str(msg.get("sender") or "Unknown").split()) or "Unknown"

        quoted_sid = str(msg.get("quoted_stanza_id") or "").strip()
        quoted_prev = _clean_preview(str(msg.get("quoted_preview") or ""), max_len=80)
        reply_prefix = ""
        if quoted_sid and quoted_sid in stanza_to_ref:
            qref = stanza_to_ref[quoted_sid]
            if quoted_prev:
                reply_prefix = f'(replying to {qref}: "{quoted_prev}") '
            else:
                reply_prefix = f"(replying to {qref}) "
        elif quoted_prev:
            reply_prefix = f'(replying to earlier: "{quoted_prev}") '

        body = " | ".join(body_parts)
        lines.append(f"[{ref_id}] {ts_part}{delta_part} {sender}: {reply_prefix}{body}")
        prev_ts = ts_val

    return "\n".join(lines), ref_map


def compute_chat_temporal_stats(
    messages: list[dict[str, Any]],
    *,
    tz: Any = None,
    active_member_count: int = 0,
    gap_divider_s: int = 7200,
) -> dict[str, Any]:
    """Compute deterministic structural and local-time activity stats for one chat."""
    eff_tz = tz if tz is not None else datetime.now().astimezone().tzinfo
    sortable = [m for m in messages if m.get("sent_ts") is not None]
    sortable.sort(key=lambda m: (float(m["sent_ts"]), str(m.get("stanza_id") or "")))

    if not sortable:
        return {
            "total_messages": 0,
            "me_messages": 0,
            "me_ratio": 0.0,
            "unique_senders": 0,
            "active_member_count": int(active_member_count),
            "work_hours_ratio": 0.0,
            "weekend_ratio": 0.0,
            "active_days": 0,
            "burst_count": 0,
            "median_gap_s": None,
            "media_image_ratio": 0.0,
            "media_doc_ratio": 0.0,
            "media_audio_ratio": 0.0,
            "first_ts_local": None,
            "last_ts_local": None,
            "latest_ts": None,
        }

    total = len(sortable)
    me_messages = 0
    senders: set[str] = set()
    work_hours = 0
    weekend = 0
    active_day_keys: set[str] = set()
    img_count = 0
    doc_count = 0
    audio_count = 0
    dts: list[datetime] = []
    ts_list: list[float] = []

    for msg in sortable:
        is_me = bool(msg["is_from_me"]) if "is_from_me" in msg else (msg.get("sender") == "Me")
        if is_me:
            me_messages += 1
            senders.add("__me__")
        else:
            sid = str(msg.get("sender_jid") or msg.get("sender") or "").strip()
            if sid:
                senders.add(sid)

        ts_val = float(msg["sent_ts"])
        ts_list.append(ts_val)
        dt_local = datetime.fromtimestamp(ts_val, tz=eff_tz)
        dts.append(dt_local)
        if dt_local.weekday() >= 5:
            weekend += 1
        elif 9 <= dt_local.hour < 19:
            work_hours += 1
        active_day_keys.add(dt_local.date().isoformat())

        mime = str(msg.get("media_mime") or "").strip().lower()
        fname = str(msg.get("media_filename") or "").strip()
        if mime.startswith("image/"):
            img_count += 1
        elif mime.startswith("audio/"):
            audio_count += 1
        elif mime.startswith("application/") or (
            fname and not mime.startswith(("image/", "audio/", "video/"))
        ):
            doc_count += 1

    gaps = [ts_list[i] - ts_list[i - 1] for i in range(1, total)]
    burst_count = 1 + sum(1 for g in gaps if g >= gap_divider_s)
    median_gap_s = round(float(statistics.median(gaps)), 1) if gaps else None

    return {
        "total_messages": total,
        "me_messages": me_messages,
        "me_ratio": round(me_messages / total, 4),
        "unique_senders": len(senders),
        "active_member_count": int(active_member_count),
        "work_hours_ratio": round(work_hours / total, 4),
        "weekend_ratio": round(weekend / total, 4),
        "active_days": len(active_day_keys),
        "burst_count": burst_count,
        "median_gap_s": median_gap_s,
        "media_image_ratio": round(img_count / total, 4),
        "media_doc_ratio": round(doc_count / total, 4),
        "media_audio_ratio": round(audio_count / total, 4),
        "first_ts_local": dts[0].strftime("%Y-%m-%d %H:%M:%S"),
        "last_ts_local": dts[-1].strftime("%Y-%m-%d %H:%M:%S"),
        "latest_ts": ts_list[-1],
    }


def _select_recent_contiguous_transcript(
    content_msgs: list[dict[str, Any]],
    *,
    max_chars: int,
    tz: Any,
    gap_divider_s: int = 7200,
) -> tuple[str, list[dict[str, Any]]]:
    """Select the newest contiguous burst-preserving suffix fitting within max_chars."""
    if not content_msgs:
        return "", []
    if max_chars <= 0:
        return "", []

    # Backward rough upper-bound scan to avoid O(N^2) formatting on huge chats.
    start = len(content_msgs)
    est_chars = 0
    for idx in range(len(content_msgs) - 1, -1, -1):
        m = content_msgs[idx]
        line_est = (
            len(str(m.get("sender") or ""))
            + len(str(m.get("text") or ""))
            + len(str(m.get("media_text") or ""))
            + min(len(str(m.get("quoted_preview") or "")), 80)
            + 80
        )
        if idx < len(content_msgs) - 1:
            gap = float(content_msgs[idx + 1]["sent_ts"]) - float(m["sent_ts"])
            if gap >= gap_divider_s:
                line_est += 28
        if start < len(content_msgs) and est_chars + line_est > max_chars * 2:
            break
        start = idx
        est_chars += line_est

    sample = content_msgs[start:]
    transcript, _ = format_time_aware_transcript(sample, tz=tz, gap_divider_s=gap_divider_s)
    # Trim strictly from the oldest end to preserve the newest contiguous suffix.
    while len(transcript) > max_chars and len(sample) > 1:
        sample = sample[1:]
        transcript, _ = format_time_aware_transcript(sample, tz=tz, gap_divider_s=gap_divider_s)

    if len(transcript) > max_chars and len(sample) == 1:
        trimmed = dict(sample[0])
        overflow = len(transcript) - max_chars
        text = str(trimmed.get("text") or "")
        media_text = str(trimmed.get("media_text") or "")
        if len(text) >= overflow:
            trimmed["text"] = text[: max(0, len(text) - overflow)]
        else:
            rem = overflow - len(text)
            trimmed["text"] = ""
            trimmed["media_text"] = media_text[: max(0, len(media_text) - rem)]
        sample = [trimmed]
        transcript, _ = format_time_aware_transcript(sample, tz=tz, gap_divider_s=gap_divider_s)
        if len(transcript) > max_chars:
            transcript = transcript[:max_chars]

    return transcript, sample


def _resolve_sender_label(
    row: dict[str, Any],
    chat_jid: str,
    resolver: Any,
) -> str:
    if row.get("is_from_me"):
        return "Me"
    sjid = str(row.get("sender_jid") or "").strip() or None
    sname = str(row.get("sender_name") or "").strip() or None
    if sjid:
        resolved = resolver.resolve(sjid, chat_jid=chat_jid, fallback_name=sname)["display_name"]
        if resolved == UNRESOLVED_LID_LABEL:
            return sname or sjid or "Unknown"
        return resolved or sname or sjid or "Unknown"
    return sname or "Unknown"


def _load_merged_lid_map(reader: LayeredVaultReader) -> dict[str, str]:
    lid_map: dict[str, str] = {}
    for conn in (reader.overlay_conn, reader.main_conn):
        if conn is None:
            continue
        for r in conn.execute("SELECT lid_jid, canonical_jid FROM lid_mappings").fetchall():
            lid = strip_device_suffix(str(r["lid_jid"] or "").strip())
            canon = strip_device_suffix(str(r["canonical_jid"] or "").strip())
            if lid and canon:
                lid_map[lid] = canon
    return lid_map


def pending_profile_chats(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    engine: str = DEFAULT_LLM_ENGINE,
    chat_jid: str | None = None,
    active_days: int | None = None,
    newest_first: bool = True,
    limit: int | None = None,
    max_chars: int = DEFAULT_PROFILE_MAX_CHARS,
    refresh: bool = False,
    tz: Any = None,
) -> list[dict[str, Any]]:
    """Derive pending Stage 1 chat-profiling payloads read-only across layers."""
    if not has_any_layer(vault_dir, overlay_dir):
        return []
    eff_tz = tz if tz is not None else datetime.now().astimezone().tzinfo
    is_fast = engine == THREAD_ENGINE_ID
    eff_max_chars = min(max_chars, FAST_PROFILE_MAX_CHARS) if is_fast else max_chars

    with LayeredVaultReader(vault_dir, overlay_dir=overlay_dir) as reader:
        existing_by_chat: dict[str, sqlite3.Row] = {}
        if not refresh and reader.enrich_conn is not None and has_chat_profiles_table(reader.enrich_conn):
            if chat_jid:
                rows = reader.enrich_conn.execute(
                    "SELECT chat_jid, data_json, source_max_ts, source_sig FROM chat_profiles WHERE engine = ? AND chat_jid = ?",
                    (engine, chat_jid),
                ).fetchall()
            else:
                rows = reader.enrich_conn.execute(
                    "SELECT chat_jid, data_json, source_max_ts, source_sig FROM chat_profiles WHERE engine = ?",
                    (engine,),
                ).fetchall()
            existing_by_chat = {str(r["chat_jid"]): r for r in rows}

        # Deterministic cutoff relative to the latest non-system message across the entire vault.
        eff_active_days = int(active_days) if active_days is not None and int(active_days) > 0 else None
        vault_max_ts = _vault_max_message_ts(reader) if eff_active_days is not None else None

        lid_map = _load_merged_lid_map(reader)
        chat_names: dict[str, str] = {}
        chat_types: dict[str, str] = {}
        active_members_by_chat: dict[str, dict[str, tuple[int, str | None]]] = {}
        deduped: dict[tuple[str, str], dict[str, Any]] = {}

        msg_where = ["sent_ts IS NOT NULL", "msg_type NOT IN (6, 10)"]
        msg_params: list[Any] = []
        gm_where = []
        gm_params: list[Any] = []
        if chat_jid:
            msg_where.append("chat_jid = ?")
            msg_params.append(chat_jid)
            gm_where.append("chat_jid = ?")
            gm_params.append(chat_jid)
        msg_sql = (
            "SELECT chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name, "
            "text, caption, link_title, quoted_stanza_id, quoted_preview, "
            "media_sha256, media_mime, media_filename, media_duration_s "
            f"FROM messages WHERE {' AND '.join(msg_where)}"
        )
        gm_sql = "SELECT chat_jid, member_jid, display_name, is_active FROM group_members"
        if gm_where:
            gm_sql += f" WHERE {' AND '.join(gm_where)}"

        def _load_layer(conn: sqlite3.Connection | None, *, is_main: bool) -> None:
            if conn is None:
                return
            for cr in conn.execute("SELECT chat_jid, display_name, chat_type FROM chats").fetchall():
                cj = str(cr["chat_jid"])
                dn = str(cr["display_name"] or "").strip()
                ct = str(cr["chat_type"] or "").strip()
                if dn and (is_main or cj not in chat_names):
                    chat_names[cj] = dn
                if ct and (is_main or cj not in chat_types):
                    chat_types[cj] = ct
            for gr in conn.execute(gm_sql, gm_params).fetchall():
                cj = str(gr["chat_jid"])
                mjid = canonicalize_jid(gr["member_jid"], lid_map)
                if not mjid:
                    continue
                is_act = int(gr["is_active"] or 0)
                dname = str(gr["display_name"] or "").strip() or None
                slot = active_members_by_chat.setdefault(cj, {})
                if is_main or mjid not in slot:
                    slot[mjid] = (is_act, dname)
            for mr in conn.execute(msg_sql, msg_params).fetchall():
                cj = str(mr["chat_jid"])
                stz = str(mr["stanza_id"] or "")
                key = (cj, stz)
                row = dict(mr)
                prev = deduped.get(key)
                if prev is None:
                    deduped[key] = row
                elif is_main:
                    for col in ("media_sha256", "media_mime", "media_filename", "media_duration_s"):
                        if not row.get(col) and prev.get(col):
                            row[col] = prev[col]
                    deduped[key] = row

        _load_layer(reader.overlay_conn, is_main=False)
        _load_layer(reader.main_conn, is_main=True)

        if not deduped:
            return []

        by_chat: dict[str, list[dict[str, Any]]] = {}
        for r in deduped.values():
            by_chat.setdefault(str(r["chat_jid"]), []).append(r)

        if eff_active_days is not None and vault_max_ts is not None:
            cutoff_ts = vault_max_ts - (float(eff_active_days) * 86400.0)
            by_chat = {
                cj: rows
                for cj, rows in by_chat.items()
                if max(float(r["sent_ts"]) for r in rows) >= cutoff_ts
            }
        if not by_chat:
            return []

        media_shas = {
            str(r["media_sha256"])
            for rows in by_chat.values()
            for r in rows
            if r.get("media_sha256")
        }
        media_ctx, _ = _load_media_context_by_sha(reader.enrich_conn, media_shas)

        active_member_jids_by_chat: dict[str, list[tuple[str, str | None]]] = {}
        jids_to_resolve: set[str] = set()
        for cj, rows in by_chat.items():
            act_list = sorted(
                (mjid, dname)
                for mjid, (is_act, dname) in active_members_by_chat.get(cj, {}).items()
                if is_act == 1
            )
            active_member_jids_by_chat[cj] = act_list
            for mjid, _ in act_list[:12]:
                jids_to_resolve.add(mjid)
            for r in rows:
                if not r.get("is_from_me") and r.get("sender_jid"):
                    jids_to_resolve.add(str(r["sender_jid"]))

        resolver = reader.identity_resolver(jids=jids_to_resolve, chat_jids=set(by_chat.keys()))

        candidates: list[tuple[float, str, dict[str, Any]]] = []
        for cj, rows in by_chat.items():
            rows.sort(key=lambda r: (float(r["sent_ts"]), str(r.get("stanza_id") or "")))
            latest_ts = float(rows[-1]["sent_ts"])
            msg_count = len(rows)
            media_text_count = 0
            for r in rows:
                sha = str(r["media_sha256"]) if r.get("media_sha256") else ""
                media_text, _, _ = media_ctx.get(sha, ("", False, ""))
                if media_text:
                    media_text_count += 1
            max_annot_updated_at, user_notes = _chat_annotations_info(reader.enrich_conn, cj)
            source_sig = chat_profile_source_sig(
                msg_count, latest_ts, media_text_count, max_annot_updated_at
            )

            delta_msgs: int | None = None
            existing = existing_by_chat.get(cj) if not refresh else None
            if existing is not None:
                if not is_enrichment_stale(existing, latest_ts, source_sig):
                    continue
                prev_max_ts = float(existing["source_max_ts"] or 0.0)
                row_sig = str(existing["source_sig"] or "")
                prev_data: dict[str, Any] = {}
                raw_prev = existing["data_json"]
                if isinstance(raw_prev, str) and raw_prev.strip():
                    try:
                        parsed_prev = json.loads(raw_prev)
                        if isinstance(parsed_prev, dict):
                            prev_data = parsed_prev
                    except json.JSONDecodeError:
                        prev_data = {}
                prev_stats = prev_data.get("structural_stats")
                prev_total = prev_stats.get("total_messages") if isinstance(prev_stats, dict) else None
                delta_msgs = (
                    msg_count - prev_total
                    if isinstance(prev_total, int) and not isinstance(prev_total, bool)
                    else None
                )
                prev_annot = str(prev_data.get("annot_updated_at") or "")
                annot_changed = bool(row_sig) and (max_annot_updated_at != prev_annot)
                gap_s = latest_ts - prev_max_ts
                sig_only_change = bool(row_sig) and (latest_ts <= prev_max_ts) and (source_sig != row_sig)
                min_new_msgs = FAST_PROFILE_MIN_NEW_MSGS if is_fast else DEEP_PROFILE_MIN_NEW_MSGS
                should_run = (
                    (delta_msgs is not None and delta_msgs >= min_new_msgs)
                    or (gap_s > PROFILE_GAP_RESYNC_SECONDS)
                    or annot_changed
                    or (not is_fast and sig_only_change)
                )
                if not should_run:
                    continue

            act_list = active_member_jids_by_chat.get(cj, [])
            member_names: list[str] = []
            seen_names: set[str] = set()
            for mjid, fallback in act_list:
                if len(member_names) >= 12:
                    break
                resolved = resolver.resolve(mjid, chat_jid=cj, fallback_name=fallback)["display_name"]
                if resolved == UNRESOLVED_LID_LABEL:
                    label = fallback or mjid
                else:
                    label = resolved or fallback or mjid
                if label and label not in seen_names:
                    seen_names.add(label)
                    member_names.append(label)

            formatted_msgs: list[dict[str, Any]] = []
            for r in rows:
                text_parts = [
                    str(r.get(col) or "").strip()
                    for col in ("text", "caption", "link_title")
                ]
                msg_text = "\n".join(p for p in text_parts if p)
                sha = str(r["media_sha256"]) if r.get("media_sha256") else ""
                media_text, _, _ = media_ctx.get(sha, ("", False, ""))
                formatted_msgs.append(
                    {
                        "stanza_id": str(r.get("stanza_id") or ""),
                        "sent_ts": float(r["sent_ts"]),
                        "is_from_me": bool(r.get("is_from_me")),
                        "sender_jid": str(r["sender_jid"]).strip() if r.get("sender_jid") else None,
                        "sender": _resolve_sender_label(r, cj, resolver),
                        "text": msg_text,
                        "media_text": media_text,
                        "quoted_stanza_id": r.get("quoted_stanza_id"),
                        "quoted_preview": r.get("quoted_preview"),
                        "media_mime": r.get("media_mime"),
                        "media_filename": r.get("media_filename"),
                        "media_duration_s": r.get("media_duration_s"),
                    }
                )

            content_msgs = [m for m in formatted_msgs if _has_transcript_content(m)]
            if not content_msgs:
                continue

            stats = compute_chat_temporal_stats(
                formatted_msgs,
                tz=eff_tz,
                active_member_count=len(act_list),
            )
            transcript, sample_msgs = _select_recent_contiguous_transcript(
                content_msgs,
                max_chars=eff_max_chars,
                tz=eff_tz,
            )
            stats_latest_ts = float(stats["latest_ts"] or 0.0)
            tz_label = datetime.fromtimestamp(stats_latest_ts, tz=eff_tz).tzname() or str(eff_tz)
            payload: dict[str, Any] = {
                "task": "profile_chat",
                "chat_jid": cj,
                "chat_name": chat_names.get(cj, cj),
                "chat_type": chat_types.get(cj, "group" if cj.endswith("@g.us") else "dm"),
                "timezone": tz_label,
                "structural_stats": stats,
                "member_names": member_names,
                "transcript": transcript,
                "_latest_msg_ts": stats["latest_ts"],
                "_sample_msg_count": len(sample_msgs),
                "_source_max_ts": stats_latest_ts,
                "_source_sig": source_sig,
                "_annot_updated_at": max_annot_updated_at,
                "_media_text_count": media_text_count,
                "_delta_msgs": delta_msgs,
            }
            if user_notes:
                payload["user_notes"] = user_notes
            candidates.append((stats_latest_ts, cj, payload))

    candidates.sort(key=lambda item: (item[0], item[1]), reverse=newest_first)
    if limit is not None and limit >= 0:
        candidates = candidates[:limit]
    return [item[2] for item in candidates]


def run_profile_chats(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    engine: str = DEFAULT_LLM_ENGINE,
    chat_jid: str | None = None,
    active_days: int | None = None,
    newest_first: bool = True,
    limit: int | None = None,
    max_chars: int = DEFAULT_PROFILE_MAX_CHARS,
    refresh: bool = False,
    runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    batch_commit: int = 5,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Run Stage 1 LLM chat profiling into enrich.sqlite (chat_profiles)."""
    t0 = time.monotonic()
    db_path = init_enrich_db(vault_dir)
    if should_stop is not None and should_stop():
        if db_path.is_file():
            chmod_private(db_path)
        return {
            "vault_dir": str(vault_dir),
            "scope": "profile",
            "engine": engine,
            "pending": 0,
            "written": 0,
            "errors": 0,
            "sample_errors": [],
            "stopped_early": True,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    reqs = pending_profile_chats(
        vault_dir,
        overlay_dir=overlay_dir,
        engine=engine,
        chat_jid=chat_jid,
        active_days=active_days,
        newest_first=newest_first,
        limit=limit,
        max_chars=max_chars,
        refresh=refresh,
    )
    if progress_cb:
        progress_cb(f"[{engine}] task=profile_chat pending={len(reqs)}")

    if not reqs:
        if db_path.is_file():
            chmod_private(db_path)
        return {
            "vault_dir": str(vault_dir),
            "scope": "profile",
            "engine": engine,
            "pending": 0,
            "written": 0,
            "errors": 0,
            "sample_errors": [],
            "elapsed_s": round(time.monotonic() - t0, 2),
        }

    if runner is None:
        try:
            cmd, extra_env, _ = resolve_adapter_command(engine)
        except Exception as exc:
            if progress_cb:
                progress_cb(f"[{engine}] skipped: {exc}")
            if db_path.is_file():
                chmod_private(db_path)
            return {
                "vault_dir": str(vault_dir),
                "scope": "profile",
                "engine": engine,
                "pending": len(reqs),
                "written": 0,
                "errors": 1,
                "sample_errors": [{"error": str(exc)}],
                "error_detail": str(exc),
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
        exec_runner = run_jsonl_adapter
    else:
        cmd, extra_env = [engine], {}
        exec_runner = runner

    meta_by_chat = {r["chat_jid"]: r for r in reqs}
    written = 0
    pending_commit = 0
    econn = connect_enrich(vault_dir, readonly=False)
    try:
        def _save(obj: dict[str, Any]) -> None:
            nonlocal written, pending_commit
            if obj.get("error"):
                return
            merged = dict(obj)
            merged.setdefault("engine", engine)
            cj = str(merged.get("chat_jid") or "").strip()
            meta = meta_by_chat.get(cj)
            raw_data = merged.get("data_json")
            data_obj: dict[str, Any] = {}
            if isinstance(raw_data, dict):
                data_obj = dict(raw_data)
            elif isinstance(raw_data, str) and raw_data.strip():
                try:
                    parsed = json.loads(raw_data)
                    if isinstance(parsed, dict):
                        data_obj = parsed
                except json.JSONDecodeError:
                    data_obj = {}
            if meta is not None:
                data_obj.setdefault("structural_stats", meta["structural_stats"])
                data_obj.setdefault("latest_msg_ts", meta["_latest_msg_ts"])
                data_obj.setdefault("sample_msg_count", meta["_sample_msg_count"])
                data_obj.setdefault("media_text_count", meta["_media_text_count"])
                data_obj["annot_updated_at"] = meta["_annot_updated_at"]
                merged["data_json"] = data_obj
                merged["source_max_ts"] = meta["_source_max_ts"]
                merged["source_sig"] = meta["_source_sig"]
            if upsert_chat_profile(econn, merged):
                written += 1
                pending_commit += 1
                if pending_commit >= batch_commit:
                    econn.commit()
                    pending_commit = 0

        _, errs = _invoke_adapter(
            exec_runner, cmd, reqs, extra_env=extra_env, on_result=_save, should_stop=should_stop
        )
        if pending_commit > 0:
            econn.commit()
    finally:
        econn.close()
        if db_path.is_file():
            chmod_private(db_path)

    out: dict[str, Any] = {
        "vault_dir": str(vault_dir),
        "scope": "profile",
        "engine": engine,
        "pending": len(reqs),
        "written": written,
        "errors": len(errs),
        "sample_errors": errs[:3] if errs else [],
        "elapsed_s": round(time.monotonic() - t0, 2),
    }
    if should_stop is not None and should_stop():
        out["stopped_early"] = True
    return out


def _extract_topic_name_tokens(name: str) -> set[str]:
    out: set[str] = set()
    for tok in _TOPIC_NAME_TOKEN_RE.findall(str(name or "").lower()):
        if len(tok) >= 3 and tok not in _TOPIC_NAME_STOP_WORDS:
            out.add(tok)
    return out


def build_topic_candidate_graph(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    engine: str = DEFAULT_LLM_ENGINE,
    max_group_members: int = 40,
    small_group_members: int = 15,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build Stage 2 non-noise chat nodes and deterministic candidate overlap edges."""
    if not has_enrich_db(vault_dir) or not has_any_layer(vault_dir, overlay_dir):
        return [], []

    with LayeredVaultReader(vault_dir, overlay_dir=overlay_dir) as reader:
        if reader.enrich_conn is None or not has_chat_profiles_table(reader.enrich_conn):
            return [], []
        profile_rows = reader.enrich_conn.execute(
            """
            SELECT chat_jid, category, relevance, summary, entities_json
            FROM chat_profiles
            WHERE engine = ? AND relevance != 'noise'
            ORDER BY chat_jid
            """,
            (engine,),
        ).fetchall()
        if not profile_rows:
            return [], []

        lid_map = _load_merged_lid_map(reader)
        raw_self_jids: set[str] = set()
        chat_names: dict[str, str] = {}
        chat_types: dict[str, str] = {}
        gm_state: dict[str, dict[str, int]] = {}
        msg_senders: dict[str, set[str]] = {}

        profiled_set = {str(r["chat_jid"]) for r in profile_rows}

        def _load_layer(conn: sqlite3.Connection | None, *, is_main: bool) -> None:
            if conn is None:
                return
            for sr in conn.execute(
                "SELECT account_jid FROM sources WHERE account_jid IS NOT NULL"
            ).fetchall():
                acct = strip_device_suffix(str(sr["account_jid"] or "").strip())
                if acct:
                    raw_self_jids.add(acct)
            for cr in conn.execute("SELECT chat_jid, display_name, chat_type FROM chats").fetchall():
                cj = str(cr["chat_jid"])
                if cj not in profiled_set:
                    continue
                dn = str(cr["display_name"] or "").strip()
                ct = str(cr["chat_type"] or "").strip()
                if dn and (is_main or cj not in chat_names):
                    chat_names[cj] = dn
                if ct and (is_main or cj not in chat_types):
                    chat_types[cj] = ct
            for gr in conn.execute("SELECT chat_jid, member_jid, is_active FROM group_members").fetchall():
                cj = str(gr["chat_jid"])
                if cj not in profiled_set:
                    continue
                mjid = canonicalize_jid(gr["member_jid"], lid_map)
                if not mjid:
                    continue
                slot = gm_state.setdefault(cj, {})
                if is_main or mjid not in slot:
                    slot[mjid] = int(gr["is_active"] or 0)
            for mr in conn.execute(
                """
                SELECT DISTINCT chat_jid, sender_jid
                FROM messages
                WHERE sender_jid IS NOT NULL AND is_from_me = 0 AND msg_type NOT IN (6, 10)
                """
            ).fetchall():
                cj = str(mr["chat_jid"])
                if cj not in profiled_set:
                    continue
                sjid = canonicalize_jid(mr["sender_jid"], lid_map)
                if sjid:
                    msg_senders.setdefault(cj, set()).add(sjid)

        _load_layer(reader.overlay_conn, is_main=False)
        _load_layer(reader.main_conn, is_main=True)

    self_jids = {canonicalize_jid(j, lid_map) or j for j in raw_self_jids} | raw_self_jids

    chats_list: list[dict[str, Any]] = []
    categories: dict[str, str] = {}
    is_dm_map: dict[str, bool] = {}
    members_map: dict[str, set[str]] = {}
    entities_norm_map: dict[str, set[str]] = {}
    name_tokens_map: dict[str, set[str]] = {}

    for pr in profile_rows:
        cj = str(pr["chat_jid"])
        ctype = chat_types.get(cj, "group" if cj.endswith("@g.us") else "dm")
        is_dm = ctype == "dm" and not cj.endswith("@g.us")
        cname = chat_names.get(cj, cj)
        category = str(pr["category"])
        relevance = str(pr["relevance"])
        summary = str(pr["summary"] or "")
        try:
            parsed_ent = json.loads(pr["entities_json"] or "[]")
            raw_entities = [str(e).strip() for e in parsed_ent if str(e).strip()] if isinstance(parsed_ent, list) else []
        except (TypeError, json.JSONDecodeError):
            raw_entities = []

        if cj in gm_state:
            member_set = {m for m, is_act in gm_state[cj].items() if is_act == 1 and m not in self_jids}
        else:
            member_set = {m for m in msg_senders.get(cj, set()) if m not in self_jids}
        if is_dm:
            peer_canon = canonicalize_jid(cj, lid_map)
            if peer_canon and peer_canon not in self_jids:
                member_set.add(peer_canon)

        categories[cj] = category
        is_dm_map[cj] = is_dm
        members_map[cj] = member_set
        entities_norm_map[cj] = {e.lower().strip() for e in raw_entities if e.strip()}
        name_tokens_map[cj] = _extract_topic_name_tokens(cname)

        chats_list.append(
            {
                "chat_jid": cj,
                "chat_name": cname,
                "chat_type": ctype,
                "category": category,
                "relevance": relevance,
                "summary": summary,
                "entities": raw_entities,
                "member_count": len(member_set),
            }
        )

    jids = [c["chat_jid"] for c in chats_list]
    edges_list: list[dict[str, Any]] = []
    for i in range(len(jids)):
        a = jids[i]
        ma = members_map[a]
        mega_a = len(ma) > max_group_members
        for j in range(i + 1, len(jids)):
            b = jids[j]
            mb = members_map[b]
            mega_b = len(mb) > max_group_members

            shared_entities = sorted(entities_norm_map[a] & entities_norm_map[b])
            shared_name_tokens = sorted(name_tokens_map[a] & name_tokens_map[b])
            if mega_a or mega_b:
                shared_members = 0
                member_jaccard = 0.0
            else:
                inter = ma & mb
                union = ma | mb
                shared_members = len(inter)
                member_jaccard = round(len(inter) / len(union), 4) if union else 0.0

            one_dm_one_small_group = (
                (is_dm_map[a] and not is_dm_map[b] and len(mb) <= small_group_members)
                or (is_dm_map[b] and not is_dm_map[a] and len(ma) <= small_group_members)
            )
            emit_edge = (
                bool(shared_entities)
                or bool(shared_name_tokens)
                or shared_members >= 2
                or (
                    one_dm_one_small_group
                    and shared_members >= 1
                    and categories[a] in _TOPIC_WORK_FIN_FAM_CATEGORIES
                    and categories[b] in _TOPIC_WORK_FIN_FAM_CATEGORIES
                )
            )
            if emit_edge:
                edges_list.append(
                    {
                        "a": a,
                        "b": b,
                        "shared_entities": shared_entities,
                        "shared_name_tokens": shared_name_tokens,
                        "shared_members": shared_members,
                        "member_jaccard": member_jaccard,
                    }
                )

    edges_list.sort(
        key=lambda e: (
            -(len(e["shared_entities"]) * 3 + len(e["shared_name_tokens"]) * 2 + e["shared_members"]),
            -e["member_jaccard"],
            e["a"],
            e["b"],
        )
    )
    return chats_list, edges_list


def format_topic_directory(
    topics: list[dict[str, Any]],
    *,
    max_chars: int | None = None,
) -> tuple[list[dict[str, Any]], set[str]]:
    """Format compact topic directory entries (optionally capped to max_chars JSON) and return allowed topic_ids."""
    out: list[dict[str, Any]] = []
    allowed_ids: set[str] = set()
    for t in topics:
        if not isinstance(t, dict):
            continue
        tid = str(t.get("topic_id") or "").strip()
        if not tid or tid in allowed_ids:
            continue
        summary_clean = _clean_single_line(str(t.get("summary") or ""))
        if max_chars is not None and len(summary_clean) > 120:
            summary_clean = summary_clean[:117] + "..."
        entry = {
            "topic_id": tid,
            "name": _clean_single_line(str(t.get("name") or tid)),
            "kind": str(t.get("kind") or "other").strip() or "other",
            "summary": summary_clean,
        }
        if max_chars is not None:
            cand_json = json.dumps([*out, entry], ensure_ascii=False)
            if len(cand_json) > max_chars:
                continue
        out.append(entry)
        allowed_ids.add(tid)
    return out, allowed_ids


def upsert_topic_assignments(
    conn: sqlite3.Connection,
    *,
    cluster_engine: str,
    assigned_by: str,
    chat_jid: str,
    assignments: list[dict[str, Any]],
    source_sig: str,
    updated_at: str | None = None,
) -> int:
    """Atomically replace topic_chats rows for one (cluster_engine, chat_jid) against existing topic_clusters."""
    eng = str(cluster_engine or "").strip()
    assigner = str(assigned_by or "").strip()
    cj = str(chat_jid or "").strip()
    if not eng or not assigner or not cj:
        raise ValueError("cluster_engine, assigned_by, and chat_jid must be non-empty")
    ts_iso = str(updated_at or _now_iso())
    sig_str = str(source_sig or "")

    was_in_tx = conn.in_transaction
    conn.execute("SAVEPOINT upsert_topic_assign_sp")
    try:
        valid_ids = {
            str(r["topic_id"])
            for r in conn.execute(
                "SELECT topic_id FROM topic_clusters WHERE engine = ?",
                (eng,),
            ).fetchall()
        }
        rows_to_insert: list[tuple[Any, ...]] = []
        seen: set[str] = set()
        for item in assignments:
            if not isinstance(item, dict):
                continue
            tid = str(item.get("topic_id") or "").strip()
            if tid not in valid_ids or tid in seen:
                continue
            seen.add(tid)
            role_raw = str(item.get("role") or "").strip()[:80]
            role = role_raw if role_raw else None
            conf_raw = item.get("confidence")
            if isinstance(conf_raw, (int, float)) and not isinstance(conf_raw, bool) and math.isfinite(float(conf_raw)):
                conf: float | None = round(max(0.0, min(1.0, float(conf_raw))), 4)
            else:
                conf = None
            rows_to_insert.append((tid, eng, cj, role, conf, assigner, sig_str, ts_iso))
            if len(rows_to_insert) >= 3:
                break

        conn.execute(
            "DELETE FROM topic_chats WHERE engine = ? AND chat_jid = ?",
            (eng, cj),
        )
        if rows_to_insert:
            conn.executemany(
                """
                INSERT INTO topic_chats
                    (topic_id, engine, chat_jid, role, confidence, assigned_by, source_sig, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )
        conn.execute("RELEASE SAVEPOINT upsert_topic_assign_sp")
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT upsert_topic_assign_sp")
        conn.execute("RELEASE SAVEPOINT upsert_topic_assign_sp")
        raise
    if not was_in_tx:
        conn.commit()
    return len(rows_to_insert)


def pending_assign_topics(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    engine: str = DEFAULT_LLM_ENGINE,
    chat_jid: str | None = None,
    limit: int | None = None,
    refresh: bool = False,
) -> list[dict[str, Any]]:
    """Derive pending incremental Stage 2 assign_topics payloads anchored on the canonical Deep topic graph."""
    if not has_enrich_db(vault_dir) or not has_any_layer(vault_dir, overlay_dir):
        return []
    is_fast = engine == THREAD_ENGINE_ID

    with LayeredVaultReader(vault_dir, overlay_dir=overlay_dir) as reader:
        if reader.enrich_conn is None or not has_chat_profiles_table(reader.enrich_conn):
            return []
        cluster_engine = _pick_preferred_cluster_engine(reader.enrich_conn, DEFAULT_LLM_ENGINE)
        if cluster_engine is None or cluster_engine == THREAD_ENGINE_ID:
            return []
        topic_rows = reader.enrich_conn.execute(
            """
            SELECT topic_id, name, kind, summary
            FROM topic_clusters
            WHERE engine = ?
            ORDER BY topic_id
            """,
            (cluster_engine,),
        ).fetchall()
        if not topic_rows:
            return []

        all_topic_ids = [str(r["topic_id"]) for r in topic_rows]
        dir_max_chars = FAST_TOPICS_DIR_MAX_CHARS if is_fast else None
        topics_dir, allowed_topic_ids = format_topic_directory(
            [dict(r) for r in topic_rows],
            max_chars=dir_max_chars,
        )
        if not allowed_topic_ids:
            return []

        tc_where = ["engine = ?"]
        tc_params: list[Any] = [cluster_engine]
        if chat_jid:
            tc_where.append("chat_jid = ?")
            tc_params.append(chat_jid)
        existing_tc_by_chat: dict[str, list[sqlite3.Row]] = {}
        for r in reader.enrich_conn.execute(
            f"SELECT chat_jid, topic_id, assigned_by, source_sig, updated_at FROM topic_chats WHERE {' AND '.join(tc_where)}",
            tc_params,
        ).fetchall():
            existing_tc_by_chat.setdefault(str(r["chat_jid"]), []).append(r)

        profiles: dict[str, dict[str, Any]] = {}
        if is_fast:
            for cj, prof in _load_best_chat_profile_rows(reader.enrich_conn).items():
                if chat_jid and cj != chat_jid:
                    continue
                if prof["relevance"] == "noise":
                    continue
                profiles[cj] = prof
        else:
            p_where = ["engine = ?", "relevance != 'noise'"]
            p_params: list[Any] = [engine]
            if chat_jid:
                p_where.append("chat_jid = ?")
                p_params.append(chat_jid)
            for r in reader.enrich_conn.execute(
                f"""
                SELECT chat_jid, category, relevance, summary, entities_json, data_json, source_max_ts, source_sig
                FROM chat_profiles
                WHERE {' AND '.join(p_where)}
                ORDER BY chat_jid
                """,
                p_params,
            ).fetchall():
                try:
                    parsed_ent = json.loads(r["entities_json"] or "[]")
                    entities = [str(e).strip() for e in parsed_ent if str(e).strip()] if isinstance(parsed_ent, list) else []
                except (TypeError, json.JSONDecodeError):
                    entities = []
                data_obj: dict[str, Any] = {}
                raw_data = r["data_json"]
                if isinstance(raw_data, str) and raw_data.strip():
                    try:
                        parsed_data = json.loads(raw_data)
                        if isinstance(parsed_data, dict):
                            data_obj = parsed_data
                    except json.JSONDecodeError:
                        data_obj = {}
                profiles[str(r["chat_jid"])] = {
                    "engine": engine,
                    "category": str(r["category"]),
                    "relevance": str(r["relevance"]),
                    "summary": str(r["summary"] or ""),
                    "entities": entities,
                    "data_json": data_obj,
                    "source_max_ts": _parse_source_max_ts(r["source_max_ts"]),
                    "source_sig": str(r["source_sig"] or ""),
                }

        if not profiles:
            return []

        chat_names: dict[str, str] = {}
        chat_types: dict[str, str] = {}
        sorted_cids = sorted(profiles.keys())
        ph = ",".join("?" for _ in sorted_cids)
        for conn, is_main in ((reader.overlay_conn, False), (reader.main_conn, True)):
            if conn is None:
                continue
            for cr in conn.execute(
                f"SELECT chat_jid, display_name, chat_type FROM chats WHERE chat_jid IN ({ph})",
                sorted_cids,
            ).fetchall():
                cj = str(cr["chat_jid"])
                dn = str(cr["display_name"] or "").strip()
                ct = str(cr["chat_type"] or "").strip()
                if dn and (is_main or cj not in chat_names):
                    chat_names[cj] = dn
                if ct and (is_main or cj not in chat_types):
                    chat_types[cj] = ct

        marker_key = "fast_topic_assign_sig" if is_fast else "topic_assign_sig"
        payloads: list[dict[str, Any]] = []
        for cj in sorted_cids:
            if limit is not None and limit >= 0 and len(payloads) >= limit:
                break
            prof = profiles[cj]
            target_sig = assign_topics_source_sig(prof["source_sig"], all_topic_ids)
            tc_rows = existing_tc_by_chat.get(cj, [])
            if not refresh:
                if tc_rows:
                    if is_fast:
                        # Protect both active and legacy Deep assignments from Fast downgrade/overwrite.
                        if any(str(r["assigned_by"] or "") != THREAD_ENGINE_ID for r in tc_rows):
                            continue
                        if all(str(r["source_sig"] or "") == target_sig for r in tc_rows):
                            continue
                    else:
                        all_fresh = True
                        prof_ts = float(prof["source_max_ts"] or 0.0)
                        for r in tc_rows:
                            row_assigner = str(r["assigned_by"] or "")
                            row_sig = str(r["source_sig"] or "")
                            if row_assigner == THREAD_ENGINE_ID:
                                all_fresh = False
                                break
                            if not row_sig:
                                upd_at = str(r["updated_at"] or "")
                                upd_epoch = _parse_iso_epoch(upd_at)
                                if upd_at and upd_epoch > 0.0 and prof_ts > upd_epoch:
                                    all_fresh = False
                                    break
                            elif row_sig != target_sig:
                                all_fresh = False
                                break
                        if all_fresh:
                            continue
                else:
                    if str(prof.get("data_json", {}).get(marker_key) or "") == target_sig:
                        continue
            _, user_notes = _chat_annotations_info(reader.enrich_conn, cj)
            payload: dict[str, Any] = {
                "task": "assign_topics",
                "chat_jid": cj,
                "chat_name": chat_names.get(cj, cj),
                "chat_type": chat_types.get(cj, "group" if cj.endswith("@g.us") else "dm"),
                "profile": {
                    "category": prof["category"],
                    "relevance": prof["relevance"],
                    "summary": prof["summary"],
                    "entities": prof["entities"],
                },
                "topics": topics_dir,
                "_cluster_engine": cluster_engine,
                "_profile_engine": prof["engine"],
                "_source_sig": target_sig,
                "_allowed_topic_ids": allowed_topic_ids,
            }
            if user_notes:
                payload["user_notes"] = user_notes
            payloads.append(payload)
    return payloads


def run_assign_topics(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    engine: str = DEFAULT_LLM_ENGINE,
    chat_jid: str | None = None,
    limit: int | None = None,
    refresh: bool = False,
    runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    batch_commit: int = 5,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Run incremental Stage 2 assign_topics into enrich.sqlite (topic_chats)."""
    t0 = time.monotonic()
    db_path = init_enrich_db(vault_dir)
    if should_stop is not None and should_stop():
        if db_path.is_file():
            chmod_private(db_path)
        return {
            "vault_dir": str(vault_dir),
            "scope": "assign_topics",
            "engine": engine,
            "pending": 0,
            "assigned": 0,
            "chats_updated": 0,
            "errors": 0,
            "sample_errors": [],
            "stopped_early": True,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    reqs = pending_assign_topics(
        vault_dir,
        overlay_dir=overlay_dir,
        engine=engine,
        chat_jid=chat_jid,
        limit=limit,
        refresh=refresh,
    )
    if progress_cb:
        progress_cb(f"[{engine}] task=assign_topics pending={len(reqs)}")

    if not reqs:
        if db_path.is_file():
            chmod_private(db_path)
        return {
            "vault_dir": str(vault_dir),
            "scope": "assign_topics",
            "engine": engine,
            "pending": 0,
            "assigned": 0,
            "chats_updated": 0,
            "errors": 0,
            "sample_errors": [],
            "elapsed_s": round(time.monotonic() - t0, 2),
        }

    if runner is None:
        try:
            cmd, extra_env, _ = resolve_adapter_command(engine)
        except Exception as exc:
            if progress_cb:
                progress_cb(f"[{engine}] skipped: {exc}")
            if db_path.is_file():
                chmod_private(db_path)
            return {
                "vault_dir": str(vault_dir),
                "scope": "assign_topics",
                "engine": engine,
                "pending": len(reqs),
                "assigned": 0,
                "chats_updated": 0,
                "errors": 1,
                "sample_errors": [{"error": str(exc)}],
                "error_detail": str(exc),
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
        exec_runner = run_jsonl_adapter
    else:
        cmd, extra_env = [engine], {}
        exec_runner = runner

    meta_by_chat = {r["chat_jid"]: r for r in reqs}
    assigned = 0
    chats_updated = 0
    pending_commit = 0
    econn = connect_enrich(vault_dir, readonly=False)
    try:
        def _save(obj: dict[str, Any]) -> None:
            nonlocal assigned, chats_updated, pending_commit
            if obj.get("error"):
                return
            cj = str(obj.get("chat_jid") or "").strip()
            meta = meta_by_chat.get(cj)
            if meta is None:
                return
            raw_assignments = obj.get("assignments")
            allowed_ids: set[str] = meta["_allowed_topic_ids"]
            filtered = (
                [
                    a
                    for a in raw_assignments
                    if isinstance(a, dict) and str(a.get("topic_id") or "").strip() in allowed_ids
                ][:3]
                if isinstance(raw_assignments, list)
                else []
            )
            written_count = upsert_topic_assignments(
                econn,
                cluster_engine=meta["_cluster_engine"],
                assigned_by=engine,
                chat_jid=cj,
                assignments=filtered,
                source_sig=meta["_source_sig"],
            )
            assigned += written_count
            chats_updated += 1
            marker_key = "fast_topic_assign_sig" if engine == THREAD_ENGINE_ID else "topic_assign_sig"
            prof_engine = str(meta.get("_profile_engine") or engine)
            row = econn.execute(
                "SELECT data_json FROM chat_profiles WHERE chat_jid = ? AND engine = ?",
                (cj, prof_engine),
            ).fetchone()
            if row is not None:
                orig_obj: dict[str, Any] = {}
                raw_data = row["data_json"]
                if isinstance(raw_data, str) and raw_data.strip():
                    try:
                        parsed = json.loads(raw_data)
                        if isinstance(parsed, dict):
                            orig_obj = parsed
                    except json.JSONDecodeError:
                        orig_obj = {}
                data_obj = dict(orig_obj)
                if written_count == 0:
                    data_obj[marker_key] = meta["_source_sig"]
                else:
                    data_obj.pop(marker_key, None)
                if engine != THREAD_ENGINE_ID:
                    data_obj["new_topic_candidate"] = bool(obj.get("new_topic_candidate"))
                if data_obj != orig_obj:
                    econn.execute(
                        "UPDATE chat_profiles SET data_json = ? WHERE chat_jid = ? AND engine = ?",
                        (json.dumps(data_obj, ensure_ascii=False), cj, prof_engine),
                    )
            pending_commit += 1
            if pending_commit >= batch_commit:
                econn.commit()
                pending_commit = 0

        _, errs = _invoke_adapter(
            exec_runner, cmd, reqs, extra_env=extra_env, on_result=_save, should_stop=should_stop
        )
        if pending_commit > 0:
            econn.commit()
    finally:
        econn.close()
        if db_path.is_file():
            chmod_private(db_path)

    out: dict[str, Any] = {
        "vault_dir": str(vault_dir),
        "scope": "assign_topics",
        "engine": engine,
        "pending": len(reqs),
        "assigned": assigned,
        "chats_updated": chats_updated,
        "errors": len(errs),
        "sample_errors": errs[:3] if errs else [],
        "elapsed_s": round(time.monotonic() - t0, 2),
    }
    if should_stop is not None and should_stop():
        out["stopped_early"] = True
    return out


def should_full_recluster(
    enrich_conn: sqlite3.Connection | None,
    *,
    engine: str = DEFAULT_LLM_ENGINE,
    threshold: int = TOPIC_RECLUSTER_THRESHOLD,
) -> tuple[bool, str]:
    """Return (should_recluster, reason) for Stage 2 thresholded global clustering."""
    if enrich_conn is None or not has_topic_clusters_table(enrich_conn):
        return True, "bootstrap"
    cnt_row = enrich_conn.execute(
        "SELECT COUNT(*) AS cnt FROM topic_clusters WHERE engine = ?",
        (engine,),
    ).fetchone()
    if cnt_row is None or int(cnt_row["cnt"] or 0) == 0:
        return True, "bootstrap"
    if not has_chat_profiles_table(enrich_conn):
        return False, "incremental"
    assigned_jids = {
        str(r["chat_jid"])
        for r in enrich_conn.execute(
            "SELECT DISTINCT chat_jid FROM topic_chats WHERE engine = ?",
            (engine,),
        ).fetchall()
    }
    trigger_count = 0
    for r in enrich_conn.execute(
        "SELECT chat_jid, data_json FROM chat_profiles WHERE engine = ? AND relevance != 'noise'",
        (engine,),
    ).fetchall():
        cj = str(r["chat_jid"])
        is_candidate = False
        has_assign_sig = False
        raw_data = r["data_json"]
        if isinstance(raw_data, str) and raw_data.strip():
            try:
                parsed = json.loads(raw_data)
                if isinstance(parsed, dict):
                    is_candidate = parsed.get("new_topic_candidate") is True
                    has_assign_sig = bool(parsed.get("topic_assign_sig"))
            except json.JSONDecodeError:
                pass
        if is_candidate or (cj not in assigned_jids and not has_assign_sig):
            trigger_count += 1
    if trigger_count >= threshold:
        return True, "threshold_reached"
    return False, "incremental"


def run_topic_clustering(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    engine: str = DEFAULT_LLM_ENGINE,
    max_group_members: int = 40,
    force_recluster: bool = False,
    recluster_threshold: int = TOPIC_RECLUSTER_THRESHOLD,
    incremental: bool = False,
    runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    assign_runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Run Stage 2 cross-chat topic clustering (or incremental assign_topics when incremental=True)."""
    t0 = time.monotonic()
    db_path = init_enrich_db(vault_dir)
    if should_stop is not None and should_stop():
        if db_path.is_file():
            chmod_private(db_path)
        return {
            "vault_dir": str(vault_dir),
            "scope": "topics",
            "mode": "incremental" if (incremental and not force_recluster) else "full",
            "reason": "stopped_early",
            "engine": engine,
            "topics_written": 0,
            "errors": 0,
            "sample_errors": [],
            "stopped_early": True,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    mode_reason = "forced" if force_recluster else "full"
    if incremental and not force_recluster:
        econn_ro = connect_enrich(vault_dir, readonly=True)
        try:
            do_full, mode_reason = should_full_recluster(
                econn_ro, engine=engine, threshold=recluster_threshold
            )
        finally:
            econn_ro.close()
        if not do_full:
            assign_res = run_assign_topics(
                vault_dir,
                overlay_dir=overlay_dir,
                engine=engine,
                runner=assign_runner or runner,
                progress_cb=progress_cb,
                should_stop=should_stop,
            )
            return {
                **assign_res,
                "scope": "topics",
                "mode": "incremental",
                "reason": mode_reason,
                "topics_written": 0,
            }

    chats_list, edges_list = build_topic_candidate_graph(
        vault_dir,
        overlay_dir=overlay_dir,
        engine=engine,
        max_group_members=max_group_members,
    )
    if progress_cb:
        progress_cb(
            f"[{engine}] task=cluster_topics chats={len(chats_list)} candidate_edges={len(edges_list)}"
        )

    if not chats_list:
        econn = connect_enrich(vault_dir, readonly=False)
        try:
            replace_topics_for_engine(econn, engine, [])
        finally:
            econn.close()
            if db_path.is_file():
                chmod_private(db_path)
        return {
            "vault_dir": str(vault_dir),
            "scope": "topics",
            "mode": "full",
            "reason": mode_reason,
            "engine": engine,
            "profiled_non_noise": 0,
            "candidate_edges": 0,
            "topics_written": 0,
            "errors": 0,
            "sample_errors": [],
            "elapsed_s": round(time.monotonic() - t0, 2),
        }

    if runner is None:
        try:
            cmd, extra_env, _ = resolve_adapter_command(engine)
        except Exception as exc:
            if progress_cb:
                progress_cb(f"[{engine}] skipped: {exc}")
            if db_path.is_file():
                chmod_private(db_path)
            return {
                "vault_dir": str(vault_dir),
                "scope": "topics",
                "mode": "full",
                "reason": mode_reason,
                "engine": engine,
                "profiled_non_noise": len(chats_list),
                "candidate_edges": len(edges_list),
                "topics_written": 0,
                "errors": 1,
                "sample_errors": [{"error": str(exc)}],
                "error_detail": str(exc),
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
        exec_runner = run_jsonl_adapter
    else:
        cmd, extra_env = [engine], {}
        exec_runner = runner

    req = {
        "task": "cluster_topics",
        "chats": chats_list,
        "candidate_edges": edges_list,
    }
    results, errs = _invoke_adapter(
        exec_runner, cmd, [req], extra_env=extra_env, should_stop=should_stop
    )

    topics_written = 0
    if results:
        last_res = results[-1]
        raw_topics = last_res.get("topics")
        if isinstance(raw_topics, list):
            econn = connect_enrich(vault_dir, readonly=False)
            try:
                now_iso = _now_iso()
                valid_topic_ids: list[str] = []
                seen_tids: set[str] = set()
                for item in raw_topics:
                    if not isinstance(item, dict):
                        continue
                    tid = str(item.get("topic_id") or "").strip()
                    name = str(item.get("name") or "").strip()
                    if not tid or not name or tid in seen_tids:
                        continue
                    seen_tids.add(tid)
                    valid_topic_ids.append(tid)
                profile_sig_by_chat: dict[str, str] = {}
                if has_chat_profiles_table(econn):
                    profile_sig_by_chat = {
                        str(r["chat_jid"]): str(r["source_sig"] or "")
                        for r in econn.execute(
                            "SELECT chat_jid, source_sig FROM chat_profiles WHERE engine = ?",
                            (engine,),
                        ).fetchall()
                    }
                prepared_topics: list[dict[str, Any]] = []
                for item in raw_topics:
                    if not isinstance(item, dict):
                        continue
                    t_copy = dict(item)
                    raw_chats = item.get("chats")
                    if isinstance(raw_chats, list):
                        chats_copy: list[dict[str, Any]] = []
                        for ch in raw_chats:
                            if not isinstance(ch, dict):
                                continue
                            cj = str(ch.get("chat_jid") or "").strip()
                            ch_copy = dict(ch)
                            ch_copy.setdefault("assigned_by", engine)
                            ch_copy["source_sig"] = assign_topics_source_sig(
                                profile_sig_by_chat.get(cj, ""), valid_topic_ids
                            )
                            ch_copy.setdefault("updated_at", now_iso)
                            chats_copy.append(ch_copy)
                        t_copy["chats"] = chats_copy
                    prepared_topics.append(t_copy)
                topics_written = replace_topics_for_engine(
                    econn,
                    engine,
                    prepared_topics,
                    elapsed_ms=last_res.get("elapsed_ms"),
                )
                if has_chat_profiles_table(econn):
                    assigned_after = {
                        str(r["chat_jid"])
                        for r in econn.execute(
                            "SELECT DISTINCT chat_jid FROM topic_chats WHERE engine = ?",
                            (engine,),
                        ).fetchall()
                    }
                    cand_updates: list[tuple[str, str, str]] = []
                    for pr in econn.execute(
                        "SELECT chat_jid, relevance, data_json, source_sig FROM chat_profiles WHERE engine = ?",
                        (engine,),
                    ).fetchall():
                        cj = str(pr["chat_jid"])
                        raw_d = pr["data_json"]
                        orig_d: dict[str, Any] = {}
                        if isinstance(raw_d, str) and raw_d.strip():
                            try:
                                parsed_raw = json.loads(raw_d)
                                if isinstance(parsed_raw, dict):
                                    orig_d = parsed_raw
                            except json.JSONDecodeError:
                                orig_d = {}
                        updated_d = dict(orig_d)
                        updated_d.pop("new_topic_candidate", None)
                        if str(pr["relevance"]) != "noise" and cj not in assigned_after:
                            updated_d["topic_assign_sig"] = assign_topics_source_sig(
                                str(pr["source_sig"] or ""), valid_topic_ids
                            )
                        else:
                            updated_d.pop("topic_assign_sig", None)
                        if updated_d != orig_d:
                            cand_updates.append(
                                (json.dumps(updated_d, ensure_ascii=False), cj, engine)
                            )
                    if cand_updates:
                        econn.executemany(
                            "UPDATE chat_profiles SET data_json = ? WHERE chat_jid = ? AND engine = ?",
                            cand_updates,
                        )
                        econn.commit()
            finally:
                econn.close()
                if db_path.is_file():
                    chmod_private(db_path)
    elif db_path.is_file():
        chmod_private(db_path)

    out: dict[str, Any] = {
        "vault_dir": str(vault_dir),
        "scope": "topics",
        "mode": "full",
        "reason": mode_reason,
        "engine": engine,
        "profiled_non_noise": len(chats_list),
        "candidate_edges": len(edges_list),
        "topics_written": topics_written,
        "errors": len(errs),
        "sample_errors": errs[:3] if errs else [],
        "elapsed_s": round(time.monotonic() - t0, 2),
    }
    if should_stop is not None and should_stop():
        out["stopped_early"] = True
    return out


def _fallback_briefing_text(data_obj: Any) -> str:
    if not isinstance(data_obj, dict):
        return ""
    parts: list[str] = []
    for k in ("title", "summary"):
        v = str(data_obj.get(k) or "").strip()
        if v:
            parts.append(v)
    raw_updates = data_obj.get("key_updates")
    if isinstance(raw_updates, list):
        for it in raw_updates:
            if isinstance(it, dict):
                txt = str(it.get("text") or "").strip()
                dt = str(it.get("date") or "").strip()
                if txt:
                    parts.append(f"{dt} {txt}".strip())
    for sec in ("decisions", "open_questions"):
        items = data_obj.get(sec)
        if isinstance(items, list):
            for it in items:
                if isinstance(it, dict):
                    txt = str(it.get("text") or "").strip()
                    if txt:
                        parts.append(txt)
    return "\n".join(parts)


def _format_chat_stage3_digest(
    code: str,
    chat_jid: str,
    task_rows: dict[str, dict[str, Any]],
    ref_map: dict[str, dict[str, str]],
) -> str:
    sid_to_tag: dict[str, str] = {}
    counter = 0

    def _alloc_tag(stanza_id: str) -> str:
        nonlocal counter
        sid = str(stanza_id or "").strip()
        if not sid:
            return ""
        if sid in sid_to_tag:
            return sid_to_tag[sid]
        counter += 1
        tag = f"{code}M{counter}"
        sid_to_tag[sid] = tag
        ref_map[tag] = {"chat_jid": chat_jid, "stanza_id": sid}
        return tag

    def _tags_suffix(stanza_ids: list[str]) -> str:
        tags = [_alloc_tag(s) for s in stanza_ids if str(s or "").strip()]
        tags = [t for t in tags if t]
        return f" [{', '.join(tags)}]" if tags else ""

    lines: list[str] = []
    min_row = task_rows.get("minutes")
    if min_row:
        data = min_row.get("data") or {}
        if data.get("title"):
            lines.append(f"Minutes: {str(data['title']).strip()}")
        if data.get("summary"):
            lines.append(f"Summary: {str(data['summary']).strip()}")
        for sec, label in (
            ("key_points", "Key point"),
            ("decisions", "Decision"),
            ("open_questions", "Open question"),
        ):
            items = data.get(sec)
            if isinstance(items, list):
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    txt = str(it.get("text") or "").strip()
                    if not txt:
                        continue
                    sids = it.get("stanza_ids") if isinstance(it.get("stanza_ids"), list) else []
                    lines.append(f"- {label}: {txt}{_tags_suffix(sids)}")

    act_row = task_rows.get("actions")
    if act_row:
        items = (act_row.get("data") or {}).get("items")
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                title = str(it.get("title") or "").strip()
                if not title:
                    continue
                kind = str(it.get("kind") or "task").strip()
                due = str(it.get("due_or_start") or "").strip()
                owner = str(it.get("owner") or "").strip()
                detail = " ".join(p for p in (due, f"owner={owner}" if owner else "") if p)
                sid = str(it.get("stanza_id") or "").strip()
                lines.append(
                    f"- Action ({kind}): {title}"
                    + (f" ({detail})" if detail else "")
                    + _tags_suffix([sid] if sid else [])
                )

    rcpt_row = task_rows.get("receipt")
    if rcpt_row:
        items = (rcpt_row.get("data") or {}).get("receipts")
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                merchant = str(it.get("merchant") or "").strip()
                total = it.get("total")
                curr = str(it.get("currency") or "").strip()
                dt = str(it.get("date") or "").strip()
                summary = str(it.get("summary") or "").strip()
                bits = [p for p in (dt, merchant, f"{curr} {total}".strip() if total is not None else "", summary) if p]
                if not bits:
                    continue
                sid = str(it.get("stanza_id") or "").strip()
                lines.append(f"- Receipt: {' | '.join(bits)}{_tags_suffix([sid] if sid else [])}")

    return "\n".join(lines)


def _remap_transcript_refs(
    transcript: str,
    local_ref_map: dict[str, str],
    code: str,
    chat_jid: str,
    global_ref_map: dict[str, dict[str, str]],
) -> str:
    if not transcript or not local_ref_map:
        return transcript
    for m_tag, sid in local_ref_map.items():
        if sid:
            global_ref_map[f"{code}{m_tag}"] = {"chat_jid": chat_jid, "stanza_id": sid}
    remapped = re.sub(r"\[(M\d+)\]", lambda m: f"[{code}{m.group(1)}]", transcript)
    remapped = re.sub(r"\(replying to (M\d+)", lambda m: f"(replying to {code}{m.group(1)}", remapped)
    return remapped


def pending_topic_briefings(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    engine: str = DEFAULT_LLM_ENGINE,
    topic_id: str | None = None,
    window_key: str | None = None,
    refresh: bool = False,
    limit: int | None = None,
    max_chars: int = DEFAULT_BRIEFING_MAX_CHARS,
    tz: Any = None,
) -> list[dict[str, Any]]:
    """Derive pending cross-chat topic_briefing payloads read-only across layers."""
    if not has_enrich_db(vault_dir) or not has_any_layer(vault_dir, overlay_dir):
        return []
    eff_tz = tz if tz is not None else datetime.now().astimezone().tzinfo

    with LayeredVaultReader(vault_dir, overlay_dir=overlay_dir) as reader:
        cluster_engine = _pick_preferred_cluster_engine(reader.enrich_conn, engine)
        if reader.enrich_conn is None or cluster_engine is None:
            return []

        t_where = ["engine = ?"]
        t_params: list[Any] = [cluster_engine]
        if topic_id:
            t_where.append("topic_id = ?")
            t_params.append(topic_id)
        topic_rows = reader.enrich_conn.execute(
            f"""
            SELECT topic_id, name, kind, summary, entities_json
            FROM topic_clusters
            WHERE {' AND '.join(t_where)}
            ORDER BY topic_id
            """,
            t_params,
        ).fetchall()
        if not topic_rows:
            return []

        topic_ids = [str(r["topic_id"]) for r in topic_rows]
        placeholders_t = ",".join("?" for _ in topic_ids)
        chat_links_raw = reader.enrich_conn.execute(
            f"""
            SELECT topic_id, chat_jid, role, confidence
            FROM topic_chats
            WHERE engine = ? AND topic_id IN ({placeholders_t})
            ORDER BY topic_id, COALESCE(confidence, 0) DESC, chat_jid ASC
            """,
            (cluster_engine, *topic_ids),
        ).fetchall()
        links_by_topic: dict[str, list[dict[str, Any]]] = {}
        all_chat_jids: set[str] = set()
        for r in chat_links_raw:
            tid = str(r["topic_id"])
            cj = str(r["chat_jid"])
            all_chat_jids.add(cj)
            links_by_topic.setdefault(tid, []).append(
                {
                    "chat_jid": cj,
                    "role": str(r["role"] or ""),
                    "confidence": float(r["confidence"]) if r["confidence"] is not None else 0.0,
                }
            )
        if not all_chat_jids:
            return []

        existing_briefings: dict[tuple[str, str], sqlite3.Row] = {}
        if not refresh and has_topic_briefings_table(reader.enrich_conn):
            b_where = ["engine = ?"]
            b_params: list[Any] = [engine]
            if topic_id:
                b_where.append("topic_id = ?")
                b_params.append(topic_id)
            if window_key:
                b_where.append("window_key = ?")
                b_params.append(window_key)
            for r in reader.enrich_conn.execute(
                f"SELECT topic_id, window_key, source_max_ts, source_sig FROM topic_briefings WHERE {' AND '.join(b_where)}",
                b_params,
            ).fetchall():
                existing_briefings[(str(r["topic_id"]), str(r["window_key"]))] = r

        chat_profiles = _load_best_chat_profiles(reader.enrich_conn)

        chat_names: dict[str, str] = {}
        latest_ts_by_chat: dict[str, float] = {}
        cw_max_ts: dict[tuple[str, str], float] = {}
        sorted_cids = sorted(all_chat_jids)
        placeholders_c = ",".join("?" for _ in sorted_cids)
        for conn, is_main in ((reader.overlay_conn, False), (reader.main_conn, True)):
            if conn is None:
                continue
            for cr in conn.execute(
                f"SELECT chat_jid, display_name FROM chats WHERE chat_jid IN ({placeholders_c})",
                sorted_cids,
            ).fetchall():
                cj = str(cr["chat_jid"])
                dn = str(cr["display_name"] or "").strip()
                if dn and (is_main or cj not in chat_names):
                    chat_names[cj] = dn
            for mr in conn.execute(
                f"""
                SELECT chat_jid, sent_ts
                FROM messages
                WHERE chat_jid IN ({placeholders_c})
                  AND msg_type NOT IN (6, 10)
                  AND sent_ts IS NOT NULL
                """,
                sorted_cids,
            ).fetchall():
                cj = str(mr["chat_jid"])
                ts_val = float(mr["sent_ts"])
                if cj not in latest_ts_by_chat or ts_val > latest_ts_by_chat[cj]:
                    latest_ts_by_chat[cj] = ts_val
                mwk = window_key_for_ts(ts_val, window="month")
                if (cj, mwk) not in cw_max_ts or ts_val > cw_max_ts[(cj, mwk)]:
                    cw_max_ts[(cj, mwk)] = ts_val

        candidates: list[tuple[str, int, str, sqlite3.Row, list[dict[str, Any]]]] = []
        for tr in topic_rows:
            tid = str(tr["topic_id"])
            links = links_by_topic.get(tid, [])
            if not links:
                continue
            if window_key:
                target_wkey = window_key
            else:
                ts_vals = [latest_ts_by_chat[lk["chat_jid"]] for lk in links if lk["chat_jid"] in latest_ts_by_chat]
                if not ts_vals:
                    continue
                target_wkey = window_key_for_ts(max(ts_vals), window="month")
            candidates.append((target_wkey, len(links), tid, tr, links))

        candidates.sort(key=lambda it: (it[0], it[1], it[2]), reverse=True)
        if not candidates:
            return []

        # Preload Stage 3 thread_enrichments for needed (chat_jid, window_key) pairs using freshness-aware SSOT.
        stage3_by_cw: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
        all_needed_pairs = {
            (lk["chat_jid"], twk)
            for twk, _, _, _, links in candidates
            for lk in links
        }
        if all_needed_pairs and has_thread_enrich_table(reader.enrich_conn):
            needed_wkeys = sorted({wk for _, wk in all_needed_pairs})
            needed_cids = sorted({cj for cj, _ in all_needed_pairs})
            ph_w = ",".join("?" for _ in needed_wkeys)
            ph_c = ",".join("?" for _ in needed_cids)
            t_rows = reader.enrich_conn.execute(
                f"""
                SELECT chat_jid, window_key, task, engine, text, data_json,
                       created_at, source_max_ts, source_sig
                FROM thread_enrichments
                WHERE task IN ('minutes', 'actions', 'receipt')
                  AND window_key IN ({ph_w})
                  AND chat_jid IN ({ph_c})
                """,
                (*needed_wkeys, *needed_cids),
            ).fetchall()
            grouped_t: dict[tuple[str, str, str], list[sqlite3.Row]] = {}
            for r in t_rows:
                key = (str(r["chat_jid"]), str(r["window_key"]))
                if key not in all_needed_pairs:
                    continue
                grouped_t.setdefault((key[0], key[1], str(r["task"])), []).append(r)
            for (cj, wk, tname), group in grouped_t.items():
                best = pick_best_enrichment_row(group, tname)
                if best is None:
                    continue
                try:
                    data_obj = json.loads(best["data_json"]) if best["data_json"] else {}
                    if not isinstance(data_obj, dict):
                        data_obj = {}
                except (TypeError, json.JSONDecodeError):
                    data_obj = {}
                stage3_by_cw.setdefault((cj, wk), {})[tname] = {
                    "engine": str(best["engine"]),
                    "text": str(best["text"] or ""),
                    "data": data_obj,
                    "source_max_ts": _parse_source_max_ts(best["source_max_ts"]),
                    "source_sig": str(best["source_sig"] or ""),
                }

        stale_candidates: list[
            tuple[str, str, sqlite3.Row, list[dict[str, Any]], float, str, str]
        ] = []
        for target_wkey, _, tid, tr, links in candidates:
            if limit is not None and limit >= 0 and len(stale_candidates) >= limit:
                break
            max_annot_updated_at, user_notes = _topic_annotations_info(reader.enrich_conn, tid)
            member_entries: list[tuple[str, str, str, str, float]] = []
            topic_max_ts = 0.0
            for lk in links:
                cj = lk["chat_jid"]
                trows = stage3_by_cw.get((cj, target_wkey), {})
                min_sig = str(trows["minutes"]["source_sig"]) if "minutes" in trows else ""
                act_sig = str(trows["actions"]["source_sig"]) if "actions" in trows else ""
                msg_cw_ts = float(cw_max_ts.get((cj, target_wkey), 0.0))
                s3_ts = max(
                    (float(v.get("source_max_ts") or 0.0) for v in trows.values()),
                    default=0.0,
                )
                cw_ts = max(msg_cw_ts, s3_ts)
                topic_max_ts = max(topic_max_ts, cw_ts)
                member_entries.append((cj, lk["role"], min_sig, act_sig, cw_ts))
            source_sig = topic_briefing_source_sig(member_entries, max_annot_updated_at)
            if not refresh:
                existing = existing_briefings.get((tid, target_wkey))
                if existing is not None and not is_enrichment_stale(existing, topic_max_ts, source_sig):
                    continue
            stale_candidates.append(
                (target_wkey, tid, tr, links, topic_max_ts, source_sig, user_notes)
            )

        if not stale_candidates:
            return []

        needed_pairs = {
            (lk["chat_jid"], twk)
            for twk, _, _, links, _, _, _ in stale_candidates
            for lk in links
        }

        # Preload fallback messages only for (chat_jid, window_key) lacking Stage 3 minutes.
        fallback_pairs = {
            pair for pair in needed_pairs if "minutes" not in stage3_by_cw.get(pair, {})
        }
        fallback_msgs_by_cw: dict[tuple[str, str], list[dict[str, Any]]] = {}
        if fallback_pairs:
            fb_cids = sorted({cj for cj, _ in fallback_pairs})
            ph_fb = ",".join("?" for _ in fb_cids)
            deduped_fb: dict[tuple[str, str], dict[str, Any]] = {}
            for conn, is_main in ((reader.overlay_conn, False), (reader.main_conn, True)):
                if conn is None:
                    continue
                for mr in conn.execute(
                    f"""
                    SELECT chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name,
                           text, caption, link_title, quoted_stanza_id, quoted_preview,
                           media_sha256, media_mime, media_filename, media_duration_s
                    FROM messages
                    WHERE chat_jid IN ({ph_fb})
                      AND msg_type NOT IN (6, 10)
                      AND sent_ts IS NOT NULL
                    """,
                    fb_cids,
                ).fetchall():
                    wkey = window_key_for_ts(mr["sent_ts"], window="month")
                    cj = str(mr["chat_jid"])
                    if (cj, wkey) not in fallback_pairs:
                        continue
                    key = (cj, str(mr["stanza_id"] or ""))
                    row = dict(mr)
                    row["_window_key"] = wkey
                    prev = deduped_fb.get(key)
                    if prev is None:
                        deduped_fb[key] = row
                    elif is_main:
                        for col in ("media_sha256", "media_mime", "media_filename", "media_duration_s"):
                            if not row.get(col) and prev.get(col):
                                row[col] = prev[col]
                        deduped_fb[key] = row

            if deduped_fb:
                fb_shas = {str(r["media_sha256"]) for r in deduped_fb.values() if r.get("media_sha256")}
                fb_media_ctx, _ = _load_media_context_by_sha(reader.enrich_conn, fb_shas)
                fb_sjs = {
                    str(r["sender_jid"])
                    for r in deduped_fb.values()
                    if not r.get("is_from_me") and r.get("sender_jid")
                }
                resolver = reader.identity_resolver(jids=fb_sjs, chat_jids=set(fb_cids))
                for r in deduped_fb.values():
                    cj = str(r["chat_jid"])
                    wkey = str(r["_window_key"])
                    msg_text = "\n".join(
                        str(r.get(col) or "").strip()
                        for col in ("text", "caption", "link_title")
                        if str(r.get(col) or "").strip()
                    )
                    sha = str(r["media_sha256"]) if r.get("media_sha256") else ""
                    media_text, _, _ = fb_media_ctx.get(sha, ("", False, ""))
                    mime = str(r.get("media_mime") or "").strip().lower()
                    if not msg_text and not media_text and not mime:
                        continue
                    fallback_msgs_by_cw.setdefault((cj, wkey), []).append(
                        {
                            "stanza_id": str(r["stanza_id"] or ""),
                            "sent_ts": float(r["sent_ts"]),
                            "sender": _resolve_sender_label(r, cj, resolver),
                            "text": msg_text,
                            "media_text": media_text,
                            "quoted_stanza_id": r.get("quoted_stanza_id"),
                            "quoted_preview": r.get("quoted_preview"),
                            "media_mime": r.get("media_mime"),
                            "media_filename": r.get("media_filename"),
                            "media_duration_s": r.get("media_duration_s"),
                        }
                    )

        payloads: list[dict[str, Any]] = []
        for target_wkey, tid, tr, links, topic_max_ts, source_sig, user_notes in stale_candidates:
            try:
                parsed_ent = json.loads(tr["entities_json"] or "[]")
                t_entities = [str(e).strip() for e in parsed_ent if str(e).strip()] if isinstance(parsed_ent, list) else []
            except (TypeError, json.JSONDecodeError):
                t_entities = []

            ref_map: dict[str, dict[str, str]] = {}
            chat_entries: list[dict[str, Any]] = []
            remaining_chars = max_chars
            num_links = len(links)
            for idx, lk in enumerate(links):
                cj = lk["chat_jid"]
                code = f"C{idx + 1}"
                share = max(200, remaining_chars // max(num_links - idx, 1)) if remaining_chars > 0 else 0
                task_rows = stage3_by_cw.get((cj, target_wkey), {})
                if "minutes" in task_rows:
                    digest = _format_chat_stage3_digest(code, cj, task_rows, ref_map)
                    if share and len(digest) > share:
                        digest = digest[:share]
                else:
                    raw_msgs = fallback_msgs_by_cw.get((cj, target_wkey), [])
                    raw_msgs.sort(key=lambda m: (m["sent_ts"], m["stanza_id"]))
                    parts_d: list[str] = []
                    if raw_msgs and share > 0:
                        transcript_raw, sample_msgs = _select_recent_contiguous_transcript(
                            raw_msgs, max_chars=share, tz=eff_tz
                        )
                        _, local_ref_map = format_time_aware_transcript(sample_msgs, tz=eff_tz)
                        parts_d.append(
                            _remap_transcript_refs(transcript_raw, local_ref_map, code, cj, ref_map)
                        )
                    other_tasks = {k: v for k, v in task_rows.items() if k in ("actions", "receipt")}
                    if other_tasks:
                        extra = _format_chat_stage3_digest(code, cj, other_tasks, ref_map)
                        if extra:
                            parts_d.append(extra)
                    digest = "\n".join(p for p in parts_d if p)
                    if share and len(digest) > share:
                        digest = digest[:share]

                remaining_chars = max(0, remaining_chars - len(digest))
                prof = chat_profiles.get(cj) or {}
                chat_entries.append(
                    {
                        "code": code,
                        "chat_jid": cj,
                        "chat_name": chat_names.get(cj, cj),
                        "role": lk["role"],
                        "category": str(prof.get("category") or ""),
                        "relevance": str(prof.get("relevance") or ""),
                        "digest": digest,
                    }
                )

            payload: dict[str, Any] = {
                "task": "topic_briefing",
                "topic_id": tid,
                "window_key": target_wkey,
                "engine": engine,
                "lang_hint": "auto",
                "topic": {
                    "name": str(tr["name"] or ""),
                    "kind": str(tr["kind"] or "other"),
                    "summary": str(tr["summary"] or ""),
                    "entities": t_entities,
                },
                "chats": chat_entries,
                "ref_map": ref_map,
                "_source_max_ts": topic_max_ts,
                "_source_sig": source_sig,
            }
            if user_notes:
                payload["user_notes"] = user_notes
            payloads.append(payload)
    return payloads


def run_topic_briefings(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    engine: str = DEFAULT_LLM_ENGINE,
    topic_id: str | None = None,
    window_key: str | None = None,
    refresh: bool = False,
    limit: int | None = None,
    max_chars: int = DEFAULT_BRIEFING_MAX_CHARS,
    tz: Any = None,
    runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    batch_commit: int = 5,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Run cross-chat topic briefings into enrich.sqlite (topic_briefings)."""
    t0 = time.monotonic()
    db_path = init_enrich_db(vault_dir)
    if should_stop is not None and should_stop():
        if db_path.is_file():
            chmod_private(db_path)
        return {
            "vault_dir": str(vault_dir),
            "scope": "briefings",
            "engine": engine,
            "pending": 0,
            "written": 0,
            "errors": 0,
            "sample_errors": [],
            "stopped_early": True,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    reqs = pending_topic_briefings(
        vault_dir,
        overlay_dir=overlay_dir,
        engine=engine,
        topic_id=topic_id,
        window_key=window_key,
        refresh=refresh,
        limit=limit,
        max_chars=max_chars,
        tz=tz,
    )
    if progress_cb:
        progress_cb(f"[{engine}] task=topic_briefing pending={len(reqs)}")

    if not reqs:
        if db_path.is_file():
            chmod_private(db_path)
        return {
            "vault_dir": str(vault_dir),
            "scope": "briefings",
            "engine": engine,
            "pending": 0,
            "written": 0,
            "errors": 0,
            "sample_errors": [],
            "elapsed_s": round(time.monotonic() - t0, 2),
        }

    if runner is None:
        try:
            cmd, extra_env, _ = resolve_adapter_command(engine)
        except Exception as exc:
            if progress_cb:
                progress_cb(f"[{engine}] skipped: {exc}")
            if db_path.is_file():
                chmod_private(db_path)
            return {
                "vault_dir": str(vault_dir),
                "scope": "briefings",
                "engine": engine,
                "pending": len(reqs),
                "written": 0,
                "errors": 1,
                "sample_errors": [{"error": str(exc)}],
                "error_detail": str(exc),
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
        exec_runner = run_jsonl_adapter
    else:
        cmd, extra_env = [engine], {}
        exec_runner = runner

    meta_by_key = {(r["topic_id"], r["window_key"]): r for r in reqs}
    written = 0
    pending_commit = 0
    econn = connect_enrich(vault_dir, readonly=False)
    try:
        def _save(obj: dict[str, Any]) -> None:
            nonlocal written, pending_commit
            if obj.get("error"):
                return
            merged = dict(obj)
            merged.setdefault("engine", engine)
            meta = meta_by_key.get(
                (str(merged.get("topic_id") or ""), str(merged.get("window_key") or ""))
            )
            if meta is not None:
                merged["source_max_ts"] = meta["_source_max_ts"]
                merged["source_sig"] = meta["_source_sig"]
            if not str(merged.get("text") or "").strip():
                raw_data = merged.get("data_json")
                data_obj: Any = raw_data
                if isinstance(raw_data, str) and raw_data.strip():
                    try:
                        data_obj = json.loads(raw_data)
                    except json.JSONDecodeError:
                        data_obj = None
                merged["text"] = _fallback_briefing_text(data_obj)
            if upsert_topic_briefing(econn, merged):
                written += 1
                pending_commit += 1
                if pending_commit >= batch_commit:
                    econn.commit()
                    pending_commit = 0

        _, errs = _invoke_adapter(
            exec_runner, cmd, reqs, extra_env=extra_env, on_result=_save, should_stop=should_stop
        )
        if pending_commit > 0:
            econn.commit()
    finally:
        econn.close()
        if db_path.is_file():
            chmod_private(db_path)

    out: dict[str, Any] = {
        "vault_dir": str(vault_dir),
        "scope": "briefings",
        "engine": engine,
        "pending": len(reqs),
        "written": written,
        "errors": len(errs),
        "sample_errors": errs[:3] if errs else [],
        "elapsed_s": round(time.monotonic() - t0, 2),
    }
    if should_stop is not None and should_stop():
        out["stopped_early"] = True
    return out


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
    total_chat_profiles = 0
    profiles_by_relevance: dict[str, int] = {}
    profiles_by_category: dict[str, int] = {}
    total_topics = 0
    total_topic_briefings = 0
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
            if has_chat_profiles_table(econn):
                for r in econn.execute(
                    "SELECT relevance, category, COUNT(*) AS count FROM chat_profiles GROUP BY relevance, category"
                ).fetchall():
                    cnt = int(r["count"] or 0)
                    total_chat_profiles += cnt
                    rel = str(r["relevance"])
                    cat = str(r["category"])
                    profiles_by_relevance[rel] = profiles_by_relevance.get(rel, 0) + cnt
                    profiles_by_category[cat] = profiles_by_category.get(cat, 0) + cnt
            if has_topic_clusters_table(econn):
                row = econn.execute("SELECT COUNT(*) AS count FROM topic_clusters").fetchone()
                total_topics = int(row["count"] or 0) if row is not None else 0
            if has_topic_briefings_table(econn):
                row = econn.execute("SELECT COUNT(*) AS count FROM topic_briefings").fetchone()
                total_topic_briefings = int(row["count"] or 0) if row is not None else 0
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
        "total_chat_profiles": total_chat_profiles,
        "profiles_by_relevance": profiles_by_relevance,
        "profiles_by_category": profiles_by_category,
        "total_topics": total_topics,
        "total_topic_briefings": total_topic_briefings,
    }


_ENRICH_MEDIA_MIMES: tuple[str, ...] = IMAGE_MIMES + AUDIO_MIMES + VIDEO_MIMES
_COUNT_MEDIA_ENGINES: tuple[str, ...] = (
    "apple-vision-26",
    "apple-dictation:zh_HK",
    "whisper-v3-turbo:auto",
    "qwen2.5-vl-3b-1024",
)


def _empty_pending_counts(active_days: int = 0) -> dict[str, Any]:
    return {
        "active_days": int(active_days) if active_days and active_days > 0 else 0,
        "fast": {
            "vision": 0,
            "dictation": 0,
            "whisper": 0,
            "vlm": 0,
            "profiles": 0,
            "assign_topics": 0,
            "threads": 0,
            "total": 0,
        },
        "deep": {
            "whisper": 0,
            "vlm_recent": 0,
            "vlm_backfill": 0,
            "profiles": 0,
            "assign_topics": 0,
            "cluster_pending": 0,
            "threads": 0,
            "briefings": 0,
            "total": 0,
            "stale_deep_messages": 0,
        },
        "stale_deep_messages": 0,
    }


def _collect_pending_media_counts(
    reader: LayeredVaultReader,
    vault_dir: Path,
    overlay_dir: Path,
    *,
    fast_vlm_enabled: bool,
    fast_vlm_min_ts: float | None,
    fast_vlm_max_blobs: int | None,
    vlm_backfill_enabled: bool,
    media_min_ts: float | None = None,
) -> tuple[int, int, int, int, int]:
    """Count pending media blobs via SQLite set diff without opening or decoding files."""
    blobs: dict[str, tuple[str, float]] = {}
    for base_dir, conn in ((vault_dir, reader.main_conn), (overlay_dir, reader.overlay_conn)):
        if conn is None:
            continue
        msg_ts_by_sha: dict[str, float] = {}
        for mr in conn.execute(
            """
            SELECT media_sha256, MAX(COALESCE(sent_ts, 0)) AS latest_ts
            FROM messages
            WHERE media_sha256 IS NOT NULL
            GROUP BY media_sha256
            """
        ).fetchall():
            msg_ts_by_sha[str(mr["media_sha256"])] = float(mr["latest_ts"] or 0.0)

        media_root = str(base_dir / "media")
        for br in conn.execute(
            """
            SELECT sha256, LOWER(COALESCE(mime, '')) AS mime, rel_disk_path
            FROM media_blobs
            WHERE rel_disk_path IS NOT NULL AND rel_disk_path != ''
            """
        ).fetchall():
            mime = str(br["mime"] or "")
            if not mime.startswith(_ENRICH_MEDIA_MIMES):
                continue
            rel_path = str(br["rel_disk_path"])
            if not os.path.isfile(os.path.join(media_root, rel_path)):
                continue
            sha = str(br["sha256"])
            latest_ts = msg_ts_by_sha.get(sha, 0.0)
            prev = blobs.get(sha)
            if prev is None or latest_ts > prev[1]:
                blobs[sha] = (mime, latest_ts)

    if not blobs:
        return 0, 0, 0, 0, 0

    done_media: set[tuple[str, str, str]] = set()
    if reader.enrich_conn is not None:
        ph = ",".join("?" for _ in _COUNT_MEDIA_ENGINES)
        for er in reader.enrich_conn.execute(
            f"SELECT sha256, task, engine FROM media_enrichments WHERE engine IN ({ph})",
            _COUNT_MEDIA_ENGINES,
        ).fetchall():
            done_media.add((str(er["sha256"]), str(er["task"]), str(er["engine"])))

    vision_tasks = TASKS_BY_ENGINE["apple-vision-26"]
    dictation_tasks = TASKS_BY_ENGINE["apple-dictation:zh_HK"]
    whisper_tasks = TASKS_BY_ENGINE["whisper-v3-turbo:auto"]
    vlm_tasks = TASKS_BY_ENGINE["qwen2.5-vl-3b-1024"]
    vlm_mimes = IMAGE_MIMES + VIDEO_MIMES

    fast_vision = 0
    fast_dictation = 0
    whisper_pending = 0
    vlm_recent_raw = 0
    vlm_backfill = 0

    for sha, (mime, latest_ts) in blobs.items():
        in_active_window = media_min_ts is None or (latest_ts or 0.0) >= media_min_ts
        if mime.startswith(IMAGE_MIMES):
            if in_active_window and any((sha, t, "apple-vision-26") not in done_media for t in vision_tasks):
                fast_vision += 1
        elif mime.startswith(AUDIO_MIMES):
            if in_active_window and any((sha, t, "apple-dictation:zh_HK") not in done_media for t in dictation_tasks):
                fast_dictation += 1
            if in_active_window and any((sha, t, "whisper-v3-turbo:auto") not in done_media for t in whisper_tasks):
                whisper_pending += 1
        if mime.startswith(vlm_mimes):
            if any((sha, t, "qwen2.5-vl-3b-1024") not in done_media for t in vlm_tasks):
                if vlm_backfill_enabled:
                    vlm_backfill += 1
                if fast_vlm_enabled and (fast_vlm_min_ts is None or latest_ts >= fast_vlm_min_ts):
                    vlm_recent_raw += 1

    if fast_vlm_max_blobs is not None:
        vlm_recent = min(vlm_recent_raw, max(0, int(fast_vlm_max_blobs)))
    else:
        vlm_recent = vlm_recent_raw
    return fast_vision, fast_dictation, whisper_pending, vlm_recent, vlm_backfill


def _load_annotation_sigs_and_times(
    enrich_conn: sqlite3.Connection | None,
) -> tuple[dict[str, str], dict[str, str], dict[str, str], dict[tuple[str, str], str]]:
    """Preload annotation version_sigs and latest updated_at timestamps in one query."""
    if enrich_conn is None or not has_user_annotations_table(enrich_conn):
        return {}, {}, {}, {}
    rows = enrich_conn.execute(
        "SELECT id, target_type, target_key, chat_jid, kind, note_text, updated_at FROM user_annotations"
    ).fetchall()
    by_chat: dict[str, list[sqlite3.Row]] = {}
    by_topic: dict[str, list[sqlite3.Row]] = {}
    chat_latest_at: dict[str, str] = {}
    win_latest_at: dict[tuple[str, str], str] = {}

    for r in rows:
        ttype = str(r["target_type"] or "")
        tk = str(r["target_key"] or "")
        upd = str(r["updated_at"] or "")
        if ttype in ("chat", "profile") and tk:
            by_chat.setdefault(tk, []).append(r)
            if upd > chat_latest_at.get(tk, ""):
                chat_latest_at[tk] = upd
        elif ttype == "message":
            cands: set[str] = set()
            if r["chat_jid"]:
                cands.add(str(r["chat_jid"]))
            if ":" in tk:
                cands.add(tk.split(":", 1)[0])
            for cj in cands:
                if not cj:
                    continue
                by_chat.setdefault(cj, []).append(r)
                if upd > chat_latest_at.get(cj, ""):
                    chat_latest_at[cj] = upd
        elif ttype in ("minutes", "action", "receipt") and "|" in tk:
            parts = tk.split("|", 2)
            if len(parts) >= 2 and parts[0] and parts[1]:
                wk_key = (parts[0], parts[1])
                if upd > win_latest_at.get(wk_key, ""):
                    win_latest_at[wk_key] = upd
        elif ttype == "topic" and tk:
            by_topic.setdefault(tk, []).append(r)
        elif ttype == "briefing" and tk:
            tid = tk.split("|", 1)[0]
            if tid:
                by_topic.setdefault(tid, []).append(r)

    chat_sigs = {cj: _format_annotations_info(grp)[0] for cj, grp in by_chat.items()}
    topic_sigs = {tid: _format_annotations_info(grp)[0] for tid, grp in by_topic.items()}
    return chat_sigs, topic_sigs, chat_latest_at, win_latest_at


def _aggregate_message_windows(
    reader: LayeredVaultReader,
) -> tuple[dict[tuple[str, str], tuple[int, float]], dict[str, tuple[int, float]]]:
    """Compute (chat_jid, window_key) and per-chat (cnt, max_ts) via single SQLite aggregate."""
    if reader.main_conn is not None and reader.overlay_conn is not None:
        rows = reader.main_conn.execute(
            """
            SELECT chat_jid, strftime('%Y-%m', sent_ts, 'unixepoch') AS wkey,
                   COUNT(*) AS cnt, MAX(sent_ts) AS max_ts
            FROM (
                SELECT chat_jid, sent_ts
                FROM messages
                WHERE sent_ts IS NOT NULL AND msg_type NOT IN (6, 10)
                UNION ALL
                SELECT l.chat_jid, l.sent_ts
                FROM live.messages l
                WHERE l.sent_ts IS NOT NULL AND l.msg_type NOT IN (6, 10)
                  AND NOT EXISTS (
                      SELECT 1 FROM messages m
                      WHERE m.chat_jid = l.chat_jid
                        AND m.stanza_id = l.stanza_id
                        AND m.sent_ts IS NOT NULL
                        AND m.msg_type NOT IN (6, 10)
                  )
            )
            GROUP BY chat_jid, wkey
            """
        ).fetchall()
    else:
        conn = reader.main_conn if reader.main_conn is not None else reader.overlay_conn
        if conn is None:
            return {}, {}
        rows = conn.execute(
            """
            SELECT chat_jid, strftime('%Y-%m', sent_ts, 'unixepoch') AS wkey,
                   COUNT(*) AS cnt, MAX(sent_ts) AS max_ts
            FROM messages
            WHERE sent_ts IS NOT NULL AND msg_type NOT IN (6, 10)
            GROUP BY chat_jid, wkey
            """
        ).fetchall()

    window_stats: dict[tuple[str, str], tuple[int, float]] = {}
    chat_stats: dict[str, tuple[int, float]] = {}
    for r in rows:
        cj = str(r["chat_jid"])
        wkey = str(r["wkey"] or "")
        cnt = int(r["cnt"] or 0)
        max_ts = float(r["max_ts"] or 0.0)
        if not wkey or cnt <= 0:
            continue
        window_stats[(cj, wkey)] = (cnt, max_ts)
        prev_cnt, prev_ts = chat_stats.get(cj, (0, 0.0))
        chat_stats[cj] = (prev_cnt + cnt, max(prev_ts, max_ts))
    return window_stats, chat_stats


def _load_profile_maps(
    enrich_conn: sqlite3.Connection | None,
) -> tuple[dict[str, dict[str, sqlite3.Row]], dict[str, dict[str, Any]]]:
    """Load chat_profiles once into per-engine row maps and best-per-chat profiles."""
    if enrich_conn is None or not has_chat_profiles_table(enrich_conn):
        return {}, {}
    rows = enrich_conn.execute(
        """
        SELECT chat_jid, engine, category, relevance, summary, entities_json,
               data_json, created_at, source_max_ts, source_sig
        FROM chat_profiles
        """
    ).fetchall()
    by_engine: dict[str, dict[str, sqlite3.Row]] = {}
    grouped: dict[str, list[sqlite3.Row]] = {}
    for r in rows:
        cj = str(r["chat_jid"])
        eng = str(r["engine"])
        by_engine.setdefault(eng, {})[cj] = r
        grouped.setdefault(cj, []).append(r)

    best_profiles: dict[str, dict[str, Any]] = {}
    for cj, grp in grouped.items():
        best = pick_best_enrichment_row(grp, "profile_chat")
        if best is None:
            continue
        data_obj: dict[str, Any] = {}
        raw_data = best["data_json"]
        if isinstance(raw_data, str) and raw_data.strip():
            try:
                parsed = json.loads(raw_data)
                if isinstance(parsed, dict):
                    data_obj = parsed
            except json.JSONDecodeError:
                data_obj = {}
        best_profiles[cj] = {
            "engine": str(best["engine"]),
            "category": str(best["category"]),
            "relevance": str(best["relevance"]),
            "data_json": data_obj,
            "source_max_ts": _parse_source_max_ts(best["source_max_ts"]),
            "source_sig": str(best["source_sig"] or ""),
        }
    return by_engine, best_profiles


def _count_pending_profiles(
    chat_stats: dict[str, tuple[int, float]],
    existing_by_chat: dict[str, sqlite3.Row],
    chat_annot_sig: dict[str, str],
    *,
    engine: str,
) -> tuple[int, int]:
    """Count pending chat profiles and stale message delta from SQLite aggregates."""
    is_fast = engine == THREAD_ENGINE_ID
    min_new_msgs = FAST_PROFILE_MIN_NEW_MSGS if is_fast else DEEP_PROFILE_MIN_NEW_MSGS
    pending = 0
    stale_msgs = 0

    for cj, (cnt, max_ts) in chat_stats.items():
        existing = existing_by_chat.get(cj)
        if existing is None:
            pending += 1
            stale_msgs += cnt
            continue
        row_sig = str(existing["source_sig"] or "")
        prev_max_ts = float(existing["source_max_ts"] or 0.0)
        prev_data: dict[str, Any] = {}
        raw_prev = existing["data_json"]
        if isinstance(raw_prev, str) and raw_prev.strip():
            try:
                parsed_prev = json.loads(raw_prev)
                if isinstance(parsed_prev, dict):
                    prev_data = parsed_prev
            except json.JSONDecodeError:
                prev_data = {}
        prev_stats = prev_data.get("structural_stats")
        prev_total = prev_stats.get("total_messages") if isinstance(prev_stats, dict) else None
        delta_msgs = (
            cnt - prev_total
            if isinstance(prev_total, int) and not isinstance(prev_total, bool)
            else None
        )
        prev_annot = str(prev_data.get("annot_updated_at") or "")
        annot_changed = bool(row_sig) and (chat_annot_sig.get(cj, "") != prev_annot)
        sig_changed = bool(row_sig) and (
            annot_changed or (delta_msgs is not None and delta_msgs != 0)
        )
        # Reuse is_enrichment_stale by projecting SQL-visible signature change onto expected_sig.
        expected_sig = "__changed__" if sig_changed else row_sig
        if not is_enrichment_stale(existing, max_ts, expected_sig):
            continue
        gap_s = max_ts - prev_max_ts
        sig_only_change = bool(row_sig) and (max_ts <= prev_max_ts) and sig_changed
        should_run = (
            (delta_msgs is not None and delta_msgs >= min_new_msgs)
            or (gap_s > PROFILE_GAP_RESYNC_SECONDS)
            or annot_changed
            or (not is_fast and sig_only_change)
        )
        if not should_run:
            continue
        pending += 1
        stale_msgs += max(0, delta_msgs) if delta_msgs is not None else cnt
    return pending, stale_msgs


def _count_pending_threads(
    window_stats: dict[tuple[str, str], tuple[int, float]],
    existing_threads: dict[tuple[str, str, str, str], sqlite3.Row],
    chat_profiles: dict[str, dict[str, Any]],
    chat_annot_latest_at: dict[str, str],
    win_annot_latest_at: dict[tuple[str, str], str],
    *,
    engine: str,
) -> int:
    """Count pending (chat_jid, window_key, task) thread windows without building transcripts."""
    pending = 0
    for (cj, wkey), (_cnt, max_ts) in window_stats.items():
        prof = chat_profiles.get(cj)
        win_annot_at = max(chat_annot_latest_at.get(cj, ""), win_annot_latest_at.get((cj, wkey), ""))
        for task in THREAD_TASKS:
            if _should_gate_thread_chat(prof, task=task, chat_jid=None, include_low=False):
                continue
            existing = existing_threads.get((cj, wkey, engine, task))
            if existing is None:
                pending += 1
                continue
            row_sig = str(existing["source_sig"] or "")
            if is_enrichment_stale(existing, max_ts, row_sig):
                pending += 1
                continue
            if win_annot_at and win_annot_at > str(existing["created_at"] or ""):
                pending += 1
    return pending


def _count_pending_topics(
    enrich_conn: sqlite3.Connection | None,
    profiles_by_engine: dict[str, dict[str, sqlite3.Row]],
    best_profiles: dict[str, dict[str, Any]],
    *,
    chat_stats: dict[str, tuple[int, float]] | None = None,
    cutoff_ts: float | None = None,
) -> tuple[int, int, int]:
    """Count (fast_assign, deep_assign, deep_cluster_pending) from topic tables only."""
    if enrich_conn is None or not has_chat_profiles_table(enrich_conn):
        return 0, 0, 0

    deep_rows = profiles_by_engine.get(DEFAULT_LLM_ENGINE, {})
    has_non_noise = any(str(r["relevance"]) != "noise" for r in deep_rows.values())
    deep_cluster_pending = 0
    if has_non_noise:
        do_full, _ = should_full_recluster(enrich_conn, engine=DEFAULT_LLM_ENGINE)
        if do_full:
            deep_cluster_pending = 1

    cluster_engine = _pick_preferred_cluster_engine(enrich_conn, DEFAULT_LLM_ENGINE)
    if cluster_engine is None or cluster_engine == THREAD_ENGINE_ID:
        return 0, 0, deep_cluster_pending

    topic_rows = enrich_conn.execute(
        "SELECT topic_id, name, kind, summary FROM topic_clusters WHERE engine = ? ORDER BY topic_id",
        (cluster_engine,),
    ).fetchall()
    if not topic_rows:
        return 0, 0, deep_cluster_pending

    all_topic_ids = [str(r["topic_id"]) for r in topic_rows]
    topic_dicts = [dict(r) for r in topic_rows]
    _, fast_allowed_ids = format_topic_directory(topic_dicts, max_chars=FAST_TOPICS_DIR_MAX_CHARS)

    existing_tc_by_chat: dict[str, list[sqlite3.Row]] = {}
    for r in enrich_conn.execute(
        "SELECT chat_jid, topic_id, assigned_by, source_sig, updated_at FROM topic_chats WHERE engine = ?",
        (cluster_engine,),
    ).fetchall():
        existing_tc_by_chat.setdefault(str(r["chat_jid"]), []).append(r)

    fast_assign = 0
    if fast_allowed_ids:
        for cj, prof in best_profiles.items():
            if prof["relevance"] == "noise":
                continue
            if cutoff_ts is not None:
                prof_ts = float(prof.get("source_max_ts") or 0.0)
                chat_ts = float((chat_stats or {}).get(cj, (0, 0.0))[1])
                if prof_ts < cutoff_ts and chat_ts < cutoff_ts:
                    continue
            target_sig = assign_topics_source_sig(prof["source_sig"], all_topic_ids)
            tc_rows = existing_tc_by_chat.get(cj, [])
            if tc_rows:
                if any(str(r["assigned_by"] or "") != THREAD_ENGINE_ID for r in tc_rows):
                    continue
                if all(str(r["source_sig"] or "") == target_sig for r in tc_rows):
                    continue
            elif str(prof.get("data_json", {}).get("fast_topic_assign_sig") or "") == target_sig:
                continue
            fast_assign += 1

    deep_assign = 0
    for cj, r in deep_rows.items():
        if str(r["relevance"]) == "noise":
            continue
        prof_sig = str(r["source_sig"] or "")
        prof_ts = _parse_source_max_ts(r["source_max_ts"])
        if cutoff_ts is not None:
            chat_ts = float((chat_stats or {}).get(cj, (0, 0.0))[1])
            if prof_ts < cutoff_ts and chat_ts < cutoff_ts:
                continue
        target_sig = assign_topics_source_sig(prof_sig, all_topic_ids)
        tc_rows = existing_tc_by_chat.get(cj, [])
        if tc_rows:
            all_fresh = True
            for tcr in tc_rows:
                row_assigner = str(tcr["assigned_by"] or "")
                row_sig = str(tcr["source_sig"] or "")
                if row_assigner == THREAD_ENGINE_ID:
                    all_fresh = False
                    break
                if not row_sig:
                    upd_at = str(tcr["updated_at"] or "")
                    upd_epoch = _parse_iso_epoch(upd_at)
                    if upd_at and upd_epoch > 0.0 and prof_ts > upd_epoch:
                        all_fresh = False
                        break
                elif row_sig != target_sig:
                    all_fresh = False
                    break
            if all_fresh:
                continue
        else:
            data_obj: dict[str, Any] = {}
            raw_data = r["data_json"]
            if isinstance(raw_data, str) and raw_data.strip():
                try:
                    parsed = json.loads(raw_data)
                    if isinstance(parsed, dict):
                        data_obj = parsed
                except json.JSONDecodeError:
                    data_obj = {}
            if str(data_obj.get("topic_assign_sig") or "") == target_sig:
                continue
        deep_assign += 1

    return fast_assign, deep_assign, deep_cluster_pending


def _count_pending_briefings(
    enrich_conn: sqlite3.Connection | None,
    window_stats: dict[tuple[str, str], tuple[int, float]],
    chat_stats: dict[str, tuple[int, float]],
    topic_annot_sig: dict[str, str],
) -> int:
    """Count stale topic briefings from topic tables, thread_enrichments watermarks, and annotations."""
    cluster_engine = _pick_preferred_cluster_engine(enrich_conn, DEFAULT_LLM_ENGINE)
    if enrich_conn is None or cluster_engine is None:
        return 0
    topic_ids = [
        str(r["topic_id"])
        for r in enrich_conn.execute(
            "SELECT topic_id FROM topic_clusters WHERE engine = ? ORDER BY topic_id",
            (cluster_engine,),
        ).fetchall()
    ]
    if not topic_ids:
        return 0

    ph_t = ",".join("?" for _ in topic_ids)
    links_by_topic: dict[str, list[tuple[str, str]]] = {}
    for r in enrich_conn.execute(
        f"""
        SELECT topic_id, chat_jid, role
        FROM topic_chats
        WHERE engine = ? AND topic_id IN ({ph_t})
        ORDER BY topic_id, COALESCE(confidence, 0) DESC, chat_jid ASC
        """,
        (cluster_engine, *topic_ids),
    ).fetchall():
        links_by_topic.setdefault(str(r["topic_id"]), []).append(
            (str(r["chat_jid"]), str(r["role"] or ""))
        )
    if not links_by_topic:
        return 0

    existing_briefings: dict[tuple[str, str], sqlite3.Row] = {}
    if has_topic_briefings_table(enrich_conn):
        for r in enrich_conn.execute(
            "SELECT topic_id, window_key, source_max_ts, source_sig FROM topic_briefings WHERE engine = ?",
            (DEFAULT_LLM_ENGINE,),
        ).fetchall():
            existing_briefings[(str(r["topic_id"]), str(r["window_key"]))] = r

    candidates: list[tuple[str, str, list[tuple[str, str]]]] = []
    needed_pairs: set[tuple[str, str]] = set()
    for tid in topic_ids:
        links = links_by_topic.get(tid)
        if not links:
            continue
        ts_vals = [chat_stats[cj][1] for cj, _ in links if cj in chat_stats]
        if not ts_vals:
            continue
        target_wkey = window_key_for_ts(max(ts_vals), window="month")
        candidates.append((tid, target_wkey, links))
        for cj, _ in links:
            needed_pairs.add((cj, target_wkey))

    if not candidates:
        return 0

    stage3_by_cw: dict[tuple[str, str], dict[str, tuple[str, float]]] = {}
    if needed_pairs and has_thread_enrich_table(enrich_conn):
        wkeys = sorted({wk for _, wk in needed_pairs})
        cids = sorted({cj for cj, _ in needed_pairs})
        ph_w = ",".join("?" for _ in wkeys)
        ph_c = ",".join("?" for _ in cids)
        grouped_t: dict[tuple[str, str, str], list[sqlite3.Row]] = {}
        for r in enrich_conn.execute(
            f"""
            SELECT chat_jid, window_key, task, engine, created_at, source_max_ts, source_sig
            FROM thread_enrichments
            WHERE task IN ('minutes', 'actions', 'receipt')
              AND window_key IN ({ph_w})
              AND chat_jid IN ({ph_c})
            """,
            (*wkeys, *cids),
        ).fetchall():
            pair = (str(r["chat_jid"]), str(r["window_key"]))
            if pair not in needed_pairs:
                continue
            grouped_t.setdefault((pair[0], pair[1], str(r["task"])), []).append(r)
        for (cj, wk, tname), grp in grouped_t.items():
            best = pick_best_enrichment_row(grp, tname)
            if best is None:
                continue
            stage3_by_cw.setdefault((cj, wk), {})[tname] = (
                str(best["source_sig"] or ""),
                _parse_source_max_ts(best["source_max_ts"]),
            )

    pending = 0
    for tid, target_wkey, links in candidates:
        member_entries: list[tuple[str, str, str, str, float]] = []
        topic_max_ts = 0.0
        for cj, role in links:
            trows = stage3_by_cw.get((cj, target_wkey), {})
            min_sig = trows["minutes"][0] if "minutes" in trows else ""
            act_sig = trows["actions"][0] if "actions" in trows else ""
            msg_cw_ts = float(window_stats.get((cj, target_wkey), (0, 0.0))[1])
            s3_ts = max((v[1] for v in trows.values()), default=0.0)
            cw_ts = max(msg_cw_ts, s3_ts)
            topic_max_ts = max(topic_max_ts, cw_ts)
            member_entries.append((cj, role, min_sig, act_sig, cw_ts))
        source_sig = topic_briefing_source_sig(member_entries, topic_annot_sig.get(tid, ""))
        existing = existing_briefings.get((tid, target_wkey))
        if existing is None or is_enrichment_stale(existing, topic_max_ts, source_sig):
            pending += 1
    return pending


def count_pending_enrichment(
    vault_dir: Path,
    *,
    overlay_dir: Path | None = None,
    active_days: int | None = None,
    fast_vlm_enabled: bool = True,
    fast_vlm_min_ts: float | None = None,
    fast_vlm_max_blobs: int | None = 10,
    vlm_backfill_enabled: bool = False,
    tz: Any = None,
) -> dict[str, Any]:
    """Count pending Fast/Deep enrichment work via lightweight SQLite watermarks (no transcript packing)."""
    del tz  # window_key_for_ts is canonically UTC across threads and briefings
    eff_active_days = int(active_days) if active_days is not None and int(active_days) > 0 else 0
    if not has_any_layer(vault_dir, overlay_dir):
        return _empty_pending_counts(eff_active_days)

    ensure_enrich_migrated(vault_dir)
    odir = resolve_overlay_dir(vault_dir, overlay_dir)
    with LayeredVaultReader(vault_dir, overlay_dir=odir) as reader:
        window_stats, chat_stats = _aggregate_message_windows(reader)
        vault_max_ts = max((ts for _, ts in chat_stats.values()), default=None) if chat_stats else None
        cutoff_ts = (
            vault_max_ts - (float(eff_active_days) * 86400.0)
            if eff_active_days > 0 and vault_max_ts is not None
            else None
        )
        fast_vision, fast_dictation, whisper_pending, vlm_recent_pending, vlm_backfill_pending = (
            _collect_pending_media_counts(
                reader,
                vault_dir,
                odir,
                fast_vlm_enabled=bool(fast_vlm_enabled),
                fast_vlm_min_ts=fast_vlm_min_ts,
                fast_vlm_max_blobs=fast_vlm_max_blobs,
                vlm_backfill_enabled=bool(vlm_backfill_enabled),
                media_min_ts=cutoff_ts,
            )
        )
        active_chat_stats = (
            {cj: stat for cj, stat in chat_stats.items() if stat[1] >= cutoff_ts}
            if cutoff_ts is not None
            else chat_stats
        )
        active_window_stats = (
            {kw: stat for kw, stat in window_stats.items() if stat[1] >= cutoff_ts}
            if cutoff_ts is not None
            else window_stats
        )
        chat_annot_sig, topic_annot_sig, chat_annot_latest_at, win_annot_latest_at = (
            _load_annotation_sigs_and_times(reader.enrich_conn)
        )
        profiles_by_engine, best_profiles = _load_profile_maps(reader.enrich_conn)

        fast_profiles, _ = _count_pending_profiles(
            active_chat_stats,
            profiles_by_engine.get(THREAD_ENGINE_ID, {}),
            chat_annot_sig,
            engine=THREAD_ENGINE_ID,
        )
        deep_profiles, stale_deep_messages = _count_pending_profiles(
            active_chat_stats,
            profiles_by_engine.get(DEFAULT_LLM_ENGINE, {}),
            chat_annot_sig,
            engine=DEFAULT_LLM_ENGINE,
        )

        fast_assign, deep_assign, deep_cluster_pending = _count_pending_topics(
            reader.enrich_conn,
            profiles_by_engine,
            best_profiles,
            chat_stats=chat_stats,
            cutoff_ts=cutoff_ts,
        )

        existing_threads: dict[tuple[str, str, str, str], sqlite3.Row] = {}
        if reader.enrich_conn is not None and has_thread_enrich_table(reader.enrich_conn):
            ph_t = ",".join("?" for _ in THREAD_TASKS)
            for r in reader.enrich_conn.execute(
                f"""
                SELECT chat_jid, window_key, task, engine, created_at, source_max_ts, source_sig
                FROM thread_enrichments
                WHERE engine IN (?, ?) AND task IN ({ph_t})
                """,
                (THREAD_ENGINE_ID, DEFAULT_LLM_ENGINE, *THREAD_TASKS),
            ).fetchall():
                existing_threads[
                    (str(r["chat_jid"]), str(r["window_key"]), str(r["engine"]), str(r["task"]))
                ] = r

        fast_threads = _count_pending_threads(
            active_window_stats,
            existing_threads,
            best_profiles,
            chat_annot_latest_at,
            win_annot_latest_at,
            engine=THREAD_ENGINE_ID,
        )
        deep_threads = _count_pending_threads(
            active_window_stats,
            existing_threads,
            best_profiles,
            chat_annot_latest_at,
            win_annot_latest_at,
            engine=DEFAULT_LLM_ENGINE,
        )
        deep_briefings = _count_pending_briefings(
            reader.enrich_conn, window_stats, chat_stats, topic_annot_sig
        )

    fast_total = (
        fast_vision
        + fast_dictation
        + whisper_pending
        + vlm_recent_pending
        + fast_profiles
        + fast_assign
        + fast_threads
    )
    deep_vlm_effective = vlm_backfill_pending if vlm_backfill_enabled else vlm_recent_pending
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
        "active_days": eff_active_days,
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
