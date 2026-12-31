# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Contextual AI orchestration, target context resolution, and pluggable provider dispatch."""

from __future__ import annotations

import inspect
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlencode, urlparse

from wa_vault.calendar_export import build_ics_event, build_reminder_payload
from wa_vault.enrich import (
    DEFAULT_LLM_ENGINE,
    LLM_ENGINE_MODELS,
    _llm_adapter_script,
    canonical_target_key,
    ensure_apple_adapter_binary,
    find_mlx_llm_runtime,
    list_user_annotations,
    run_jsonl_adapter,
)
from wa_vault.face_sync import get_faces_for_shas
from wa_vault.layered import LayeredVaultReader
from wa_vault.mlx_lock import MlxResourceLock, get_mlx_lock
from wa_vault.settings import AppSettings, is_loopback_url

CONTEXTUAL_ACTIONS: tuple[str, ...] = (
    "ask",
    "summarize",
    "extract_event",
    "extract_task",
    "extract_receipt",
)

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL | re.IGNORECASE)

_ACTION_SCHEMAS: dict[str, tuple[str, str]] = {
    "ask": (
        '{"answer": "Concise factual answer grounded in the context", "citations": ["ref or stanza_id"]}',
        "Answer the user's question accurately and concisely based on the context.",
    ),
    "summarize": (
        '{"answer": "Concise summary", "key_points": ["Point 1"], "citations": ["ref or stanza_id"]}',
        "Summarize the target item and its surrounding context concisely.",
    ),
    "extract_event": (
        '{"title": "Event title", "start": "YYYY-MM-DD or YYYY-MM-DDTHH:MM or null", '
        '"end": "YYYY-MM-DD or YYYY-MM-DDTHH:MM or null", "all_day": false, '
        '"location": "Location or empty string", "notes": "Brief notes"}',
        "Extract the single most relevant calendar event from this context.",
    ),
    "extract_task": (
        '{"title": "Concrete task or reminder title", '
        '"due": "YYYY-MM-DD or YYYY-MM-DDTHH:MM or null", "notes": "Brief notes"}',
        "Extract the single most relevant actionable task or reminder from this context.",
    ),
    "extract_receipt": (
        '{"merchant": "Merchant or payee", "date": "YYYY-MM-DD or null", '
        '"currency": "ISO code e.g. HKD", "total": "0.00", '
        '"payer": "Person who paid or empty string", '
        '"category": "food|transport|shopping|bills|tech|travel|other", "summary": "Brief description"}',
        "Extract the receipt or payment record from this context.",
    ),
}


def extract_json_object(text: str) -> dict[str, Any] | None:
    """Strip think tags/code fences and parse the outermost JSON object, or return None."""
    cleaned = _THINK_BLOCK_RE.sub("", str(text or "")).strip()
    if not cleaned:
        return None
    fence = _CODE_FENCE_RE.match(cleaned)
    if fence:
        cleaned = fence.group(1).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start >= 0 and end > start:
        try:
            parsed = json.loads(cleaned[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


def _query_helpers() -> tuple[Callable[[str], str], Callable[[str], str]]:
    from wa_vault.server import _fts_escape_query, visible_message_sql

    return visible_message_sql, _fts_escape_query


def _fmt_ts(ts: Any) -> str:
    if ts is None:
        return ""
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (OverflowError, OSError, TypeError, ValueError):
        return ""


def _split_composite_key(raw: str, *, require_at_prefix: bool = False) -> tuple[str | None, str]:
    for sep in ("|", "::", ":"):
        if sep in raw:
            # Preserve device suffixes inside @lid / @s.whatsapp.net JIDs (e.g. "123:1@lid:STZ").
            left, right = raw.rsplit(sep, 1) if sep == ":" else raw.split(sep, 1)
            left_s, right_s = left.strip(), right.strip()
            if left_s and right_s and (not require_at_prefix or "@" in left_s):
                return left_s, right_s
    return None, raw.strip()


def _lookup_chat_for_stanza(reader: LayeredVaultReader, stanza_id: str) -> str | None:
    for conn in (reader.main_conn, reader.overlay_conn):
        if conn is None:
            continue
        row = conn.execute(
            "SELECT chat_jid FROM messages WHERE stanza_id = ? ORDER BY sent_ts DESC LIMIT 1",
            (stanza_id,),
        ).fetchone()
        if row and row["chat_jid"]:
            return str(row["chat_jid"])
    return None


def _lookup_messages_for_sha(
    reader: LayeredVaultReader, sha256: str, chat_jid: str | None = None
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    sql = (
        "SELECT chat_jid, stanza_id, sent_ts, sender_jid, sender_name, is_from_me, "
        "msg_type, text, caption, media_filename, media_mime, media_sha256 "
        "FROM messages WHERE media_sha256 = ?"
    )
    params: list[Any] = [sha256]
    if chat_jid:
        sql += " AND chat_jid = ?"
        params.append(chat_jid)
    sql += " ORDER BY sent_ts DESC LIMIT 5"
    for conn in (reader.main_conn, reader.overlay_conn):
        if conn is None:
            continue
        for r in conn.execute(sql, params).fetchall():
            key = (str(r["chat_jid"]), str(r["stanza_id"]))
            if key in seen:
                continue
            seen.add(key)
            rows.append(dict(r))
    return rows


def _matched_people_names(faces: list[dict[str, Any]]) -> list[str]:
    by_key: dict[str, str] = {}
    for f in faces:
        name = str(f.get("display_name") or "").strip()
        if not name:
            continue
        key = str(f.get("person_uuid") or "").strip() or name
        by_key.setdefault(key, name)
    return sorted(set(by_key.values()))


def _dedup_matched_faces(faces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate matched faces per person_uuid (keeping best score) while preserving unmatched detections."""
    best_by_person: dict[str, dict[str, Any]] = {}
    unmatched: list[dict[str, Any]] = []
    for f in faces:
        puuid = str(f.get("person_uuid") or "").strip()
        if not puuid or not str(f.get("display_name") or "").strip():
            unmatched.append(f)
            continue
        prev = best_by_person.get(puuid)
        rank = (
            float(f.get("score") or 0.0),
            float(f.get("det_score") or 0.0),
            -int(f.get("face_idx") or 0),
        )
        if prev is None:
            best_by_person[puuid] = f
        else:
            prev_rank = (
                float(prev.get("score") or 0.0),
                float(prev.get("det_score") or 0.0),
                -int(prev.get("face_idx") or 0),
            )
            if rank > prev_rank:
                best_by_person[puuid] = f
    combined = list(best_by_person.values()) + unmatched
    combined.sort(key=lambda f: int(f.get("face_idx") or 0))
    return combined


def _format_messages_lines(
    reader: LayeredVaultReader,
    chat_jid: str,
    rows: list[dict[str, Any]],
    enrich_by_sha: dict[str, dict[str, list[dict[str, Any]]]],
    *,
    target_stanza: str | None = None,
    faces_by_sha: dict[str, list[dict[str, Any]]] | None = None,
) -> list[str]:
    resolver = reader.identity_resolver()
    if faces_by_sha is None:
        row_shas = [str(r.get("media_sha256") or "").strip() for r in rows if r.get("media_sha256")]
        faces_by_sha = get_faces_for_shas(reader.vault_dir, row_shas) if row_shas else {}
    lines: list[str] = []
    for r in rows:
        stz = str(r.get("stanza_id") or "")
        if r.get("is_from_me"):
            sender = "Me"
        else:
            sender = resolver.resolve(
                r.get("sender_jid"),
                chat_jid=chat_jid,
                fallback_name=r.get("sender_name"),
            )["display_name"]
        parts: list[str] = []
        txt = str(r.get("text") or "").strip()
        cap = str(r.get("caption") or "").strip()
        fname = str(r.get("media_filename") or "").strip()
        if txt:
            parts.append(txt)
        if cap:
            parts.append(f"Caption: {cap}")
        if fname:
            parts.append(f"File: {fname}")
        sha = str(r.get("media_sha256") or "").strip()
        if sha:
            if sha in enrich_by_sha:
                for task_name in ("ocr", "transcript", "describe", "action", "labels"):
                    entries = enrich_by_sha[sha].get(task_name) or []
                    if entries:
                        etext = str(entries[0].get("text") or "").strip()
                        if etext:
                            parts.append(f"{task_name.upper()}: {etext[:400]}")
            people_names = _matched_people_names(faces_by_sha.get(sha) or [])
            if people_names:
                parts.append(f"PEOPLE: {', '.join(people_names)}")
        body = " | ".join(parts) if parts else f"[msg_type={r.get('msg_type')}]"
        marker = " [TARGET]" if target_stanza and stz == target_stanza else ""
        lines.append(f"[{stz}]{marker} {_fmt_ts(r.get('sent_ts'))} {sender}: {body}")
    return lines


def _pull_surrounding_messages(
    reader: LayeredVaultReader,
    chat_jid: str,
    stanza_id: str,
    *,
    radius: int = 4,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, list[dict[str, Any]]]]]:
    vis_fn, fts_fn = _query_helpers()
    res = reader.get_messages(
        chat_jid,
        limit=max(12, radius * 2 + 2),
        before_id=None,
        after_id=None,
        around_stanza=stanza_id,
        q="",
        visible_sql_fn=vis_fn,
        fts_escape_fn=fts_fn,
    )
    if res is None:
        return [], {}
    rows, _, _ = res
    idx = next((i for i, r in enumerate(rows) if str(r.get("stanza_id")) == stanza_id), None)
    if idx is not None:
        rows = rows[max(0, idx - radius) : idx + radius + 1]
    shas = [str(r["media_sha256"]) for r in rows if r.get("media_sha256")]
    enrich_map = reader.get_enrichments_for_shas(shas) if shas else {}
    return rows, enrich_map


_SECTION_LABELS: dict[str, str] = {
    "summary": "Summary",
    "key_points": "Key Point",
    "decisions": "Decision",
    "open_questions": "Open Question",
    "key_updates": "Key Update",
}


def _extract_subitem(
    data: dict[str, Any],
    fallback_text: str,
    section: str,
    idx: int,
) -> tuple[str, list[str], list[dict[str, str]]]:
    """Extract a single selectable minutes/briefing sub-item by section name and index."""
    if section == "summary":
        raw = str(data.get("summary") or data.get("executive_summary") or fallback_text or "")
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        if not lines:
            return "", [], []
        if 0 <= idx < len(lines):
            return lines[idx], [], []
        return "\n".join(lines), [], []

    if section not in ("key_points", "decisions", "open_questions", "key_updates"):
        return "", [], []

    items = data.get(section)
    if not isinstance(items, list) or not (0 <= idx < len(items)):
        return "", [], []

    entry = items[idx]
    if isinstance(entry, str):
        return entry.strip(), [], []
    if not isinstance(entry, dict):
        return "", [], []

    text = str(
        entry.get("text")
        or entry.get("summary")
        or entry.get("update")
        or entry.get("title")
        or entry.get("decision")
        or entry.get("question")
        or ""
    ).strip()

    sids_raw = entry.get("source_stanza_ids") or entry.get("stanza_ids") or entry.get("stanza_id")
    if isinstance(sids_raw, list):
        sids = [str(s).strip() for s in sids_raw if str(s or "").strip()]
    elif sids_raw:
        sids = [str(sids_raw).strip()]
    else:
        sids = []

    refs: list[dict[str, str]] = []
    raw_refs = entry.get("source_refs") or entry.get("refs") or entry.get("sources") or []
    if isinstance(raw_refs, list):
        for r in raw_refs:
            if not isinstance(r, dict):
                continue
            cj = str(r.get("chat_jid") or "").strip()
            stz = str(r.get("stanza_id") or "").strip()
            if cj or stz:
                refs.append({"chat_jid": cj, "stanza_id": stz})
    if not refs and (entry.get("chat_jid") or entry.get("stanza_id")):
        cj = str(entry.get("chat_jid") or "").strip()
        stz = str(entry.get("stanza_id") or "").strip()
        if cj or stz:
            refs.append({"chat_jid": cj, "stanza_id": stz})
    return text, sids, refs


def _merge_annotations(
    vault_dir: Path,
    *,
    target_type: str,
    target_key: str,
    chat_jid: str | None,
    parent_key: str | None = None,
) -> list[dict[str, Any]]:
    target_rows = list_user_annotations(
        vault_dir, target_type=target_type, target_key=target_key, limit=50
    )
    seen_ids = {int(a["id"]) for a in target_rows}
    merged = list(target_rows)
    if parent_key and parent_key != target_key:
        parent_rows = list_user_annotations(
            vault_dir, target_type=target_type, target_key=parent_key, limit=50
        )
        for a in parent_rows:
            aid = int(a["id"])
            if aid not in seen_ids:
                seen_ids.add(aid)
                merged.append({**a, "inherited": True})
    if chat_jid and (target_type, target_key) != ("chat", chat_jid):
        chat_rows = list_user_annotations(
            vault_dir, target_type="chat", target_key=chat_jid, limit=50
        )
        for a in chat_rows:
            aid = int(a["id"])
            if aid not in seen_ids:
                seen_ids.add(aid)
                merged.append(a)
    return merged


def resolve_target_context(
    reader: LayeredVaultReader,
    vault_dir: Path,
    *,
    target_type: str,
    target_key: str,
    chat_jid: str | None = None,
    stanza_id: str | None = None,
    window_key: str | None = None,
    sha256: str | None = None,
    engine: str | None = None,
) -> dict[str, Any]:
    """Resolve read-only context, source refs, and user annotations for any of the 9 target types."""
    tk = canonical_target_key(target_type, target_key)
    tt = target_type.strip()
    resolved_chat = (chat_jid or "").strip() or None
    resolved_stanza = (stanza_id or "").strip() or None
    resolved_window = (window_key or "").strip() or None
    resolved_sha = (sha256 or "").strip() or None

    source_refs: list[dict[str, Any]] = []
    structured_item: Any = None
    context_lines: list[str] = []
    label = f"{tt}: {tk}"

    if tt == "message":
        split_chat, split_stz = _split_composite_key(tk, require_at_prefix=True)
        if not resolved_chat and split_chat:
            resolved_chat = split_chat
        resolved_stanza = resolved_stanza or split_stz
        if not resolved_chat and resolved_stanza:
            resolved_chat = _lookup_chat_for_stanza(reader, resolved_stanza)
        if resolved_chat and resolved_stanza:
            chat_meta = reader.get_chat(resolved_chat)
            chat_name = (chat_meta or {}).get("display_name") or resolved_chat
            label = f"Message in {chat_name}"
            rows, enrich_map = _pull_surrounding_messages(
                reader, resolved_chat, resolved_stanza, radius=4
            )
            target_row = next(
                (r for r in rows if str(r.get("stanza_id")) == resolved_stanza), None
            )
            if target_row is not None:
                structured_item = dict(target_row)
                t_sha = str(target_row.get("media_sha256") or "").strip()
                if t_sha:
                    resolved_sha = resolved_sha or t_sha
                    if t_sha in enrich_map:
                        structured_item["media_enrichments"] = enrich_map[t_sha]
            context_lines.append(f"Chat: {chat_name} ({resolved_chat})")
            context_lines.extend(
                _format_messages_lines(
                    reader,
                    resolved_chat,
                    rows,
                    enrich_map,
                    target_stanza=resolved_stanza,
                )
            )
            for r in rows:
                source_refs.append(
                    {
                        "chat_jid": resolved_chat,
                        "stanza_id": str(r.get("stanza_id") or ""),
                        "sent_ts": r.get("sent_ts"),
                        "is_target": str(r.get("stanza_id") or "") == resolved_stanza,
                    }
                )

    elif tt == "media":
        resolved_sha = resolved_sha or tk
        media_shas = [s.strip() for s in resolved_sha.split(",") if s.strip()] or [resolved_sha]
        primary_sha = media_shas[0]
        blob_hit = reader.find_media_blob(primary_sha)
        enrich_map = reader.get_enrichments_for_shas(media_shas)
        sha_enrich = enrich_map.get(primary_sha, {})
        faces_map = get_faces_for_shas(reader.vault_dir, media_shas)
        sha_faces = _dedup_matched_faces(faces_map.get(primary_sha, []))
        all_faces = [f for s in media_shas for f in (faces_map.get(s) or [])]
        people_names = _matched_people_names(all_faces)
        msg_hits = _lookup_messages_for_sha(reader, primary_sha, resolved_chat)
        if msg_hits:
            if not resolved_chat:
                resolved_chat = str(msg_hits[0]["chat_jid"])
            if not resolved_stanza:
                resolved_stanza = str(msg_hits[0]["stanza_id"])
        blob_info = blob_hit[0] if blob_hit else None
        fname = (msg_hits[0].get("media_filename") if msg_hits else None) or ""
        mime = (blob_info or {}).get("mime") or (msg_hits[0].get("media_mime") if msg_hits else "") or ""
        label = f"Media: {fname or mime or primary_sha[:12]}"
        structured_item = {
            "sha256": primary_sha,
            "blob": blob_info,
            "enrichments": sha_enrich,
            "faces": sha_faces,
            "people": people_names,
            "messages": msg_hits,
        }
        context_lines.append(f"Media SHA256: {resolved_sha} (mime={mime or 'unknown'})")
        if fname:
            context_lines.append(f"Filename: {fname}")
        if people_names:
            context_lines.append(f"PEOPLE: {', '.join(people_names)}")
        for s in media_shas:
            for task_name, entries in (enrich_map.get(s) or {}).items():
                for entry in entries[:1]:
                    etext = str(entry.get("text") or "").strip()
                    if etext:
                        context_lines.append(f"Enrichment [{task_name}/{entry.get('engine')}]: {etext}")
        if resolved_chat and resolved_stanza:
            rows, surr_enrich = _pull_surrounding_messages(
                reader, resolved_chat, resolved_stanza, radius=2
            )
            if rows:
                context_lines.append("Surrounding chat context:")
                context_lines.extend(
                    _format_messages_lines(
                        reader,
                        resolved_chat,
                        rows,
                        surr_enrich,
                        target_stanza=resolved_stanza,
                    )
                )
        for m in msg_hits:
            source_refs.append(
                {
                    "sha256": resolved_sha,
                    "chat_jid": str(m.get("chat_jid") or ""),
                    "stanza_id": str(m.get("stanza_id") or ""),
                    "sent_ts": m.get("sent_ts"),
                }
            )

    elif tt == "chat":
        resolved_chat = resolved_chat or tk
        chat_meta = reader.get_chat(resolved_chat)
        chat_name = (chat_meta or {}).get("display_name") or resolved_chat
        label = f"Chat: {chat_name}"
        vis_fn, fts_fn = _query_helpers()
        msg_res = reader.get_messages(
            resolved_chat,
            limit=25,
            before_id=None,
            after_id=None,
            around_stanza=None,
            q="",
            visible_sql_fn=vis_fn,
            fts_escape_fn=fts_fn,
        )
        rows = msg_res[0] if msg_res is not None else []
        shas = [str(r["media_sha256"]) for r in rows if r.get("media_sha256")]
        enrich_map = reader.get_enrichments_for_shas(shas) if shas else {}
        profiles = reader.list_chat_profiles(limit=5000).get("items", [])
        prof = next((p for p in profiles if p.get("chat_jid") == resolved_chat), None)
        structured_item = {
            "chat": chat_meta,
            "profile": prof,
            "recent_message_count": len(rows),
        }
        context_lines.append(
            f"Chat: {chat_name} ({resolved_chat}, type={(chat_meta or {}).get('chat_type') or 'unknown'})"
        )
        if prof:
            context_lines.append(
                f"Profile [{prof.get('category')}/{prof.get('relevance')}]: {prof.get('summary')}"
            )
        context_lines.extend(_format_messages_lines(reader, resolved_chat, rows, enrich_map))
        for r in rows[-10:]:
            source_refs.append(
                {
                    "chat_jid": resolved_chat,
                    "stanza_id": str(r.get("stanza_id") or ""),
                    "sent_ts": r.get("sent_ts"),
                }
            )

    elif tt == "receipt":
        receipts = reader.list_receipts(
            chat_jid=resolved_chat, window_key=resolved_window, limit=500
        ).get("items", [])
        matched = None
        tk_low = tk.lower()
        for idx, it in enumerate(receipts):
            stz = str(it.get("stanza_id") or "").strip()
            cj = str(it.get("chat_jid") or "")
            wk = str(it.get("window_key") or "")
            merch = str(it.get("merchant") or "")
            candidates = {
                f"{cj}|{wk}|{stz}|{merch}",
                f"{cj}|{wk}|{stz}",
                f"{cj}|{wk}|{merch}",
                f"{cj}|{wk}|{idx}",
                f"{cj}:{wk}:{stz}",
                f"{cj}:{wk}:{idx}",
            }
            if tk in candidates or tk_low == f"{cj}|{wk}|{stz}|{merch}".lower():
                matched = it
                break
        if matched is None:
            if resolved_stanza:
                matched = next(
                    (it for it in receipts if str(it.get("stanza_id") or "").strip() == resolved_stanza),
                    None,
                )
            elif tk:
                matched = next(
                    (it for it in receipts if str(it.get("stanza_id") or "").strip() == tk),
                    None,
                )
        if matched is None and receipts and (resolved_chat or resolved_window):
            parts = [p.strip() for p in tk.split("|") if p.strip()]
            needle = (parts[-1] if len(parts) >= 2 else tk).lower()
            matched = next(
                (it for it in receipts if needle and needle in str(it.get("merchant") or "").lower()),
                receipts[0],
            )
        if matched is not None:
            structured_item = matched
            resolved_chat = resolved_chat or str(matched.get("chat_jid") or "") or None
            resolved_stanza = resolved_stanza or str(matched.get("stanza_id") or "") or None
            resolved_window = resolved_window or str(matched.get("window_key") or "") or None
            resolved_sha = resolved_sha or str(matched.get("media_sha256") or "") or None
            label = f"Receipt: {matched.get('merchant') or 'Unknown'} ({matched.get('currency') or ''} {matched.get('total') or ''})".strip()
            context_lines.append(
                f"Receipt: merchant={matched.get('merchant')}, date={matched.get('date')}, "
                f"amount={matched.get('currency')} {matched.get('total')}, payer={matched.get('payer')}, "
                f"category={matched.get('category')}, summary={matched.get('summary')}"
            )
            if resolved_sha:
                sha_enrich = reader.get_enrichments_for_shas([resolved_sha]).get(resolved_sha, {})
                for entry in sha_enrich.get("ocr") or []:
                    if entry.get("text"):
                        context_lines.append(f"Receipt OCR: {entry['text'][:600]}")
            if resolved_chat and resolved_stanza:
                rows, enrich_map = _pull_surrounding_messages(
                    reader, resolved_chat, resolved_stanza, radius=3
                )
                context_lines.extend(
                    _format_messages_lines(
                        reader, resolved_chat, rows, enrich_map, target_stanza=resolved_stanza
                    )
                )
                source_refs.append(
                    {"chat_jid": resolved_chat, "stanza_id": resolved_stanza, "sent_ts": matched.get("sent_ts")}
                )

    elif tt == "action":
        actions = reader.list_actions(
            chat_jid=resolved_chat, window_key=resolved_window, limit=500
        ).get("items", [])
        matched = None
        tk_low = tk.lower()
        for idx, it in enumerate(actions):
            stz = str(it.get("stanza_id") or "").strip()
            cj = str(it.get("chat_jid") or "")
            wk = str(it.get("window_key") or "")
            title = str(it.get("title") or "")
            candidates = {
                f"{cj}|{wk}|{stz}|{title}",
                f"{cj}|{wk}|{stz}",
                f"{cj}|{wk}|{title}",
                f"{cj}|{wk}|{idx}",
                f"{cj}:{wk}:{stz}",
                title,
            }
            if tk in candidates or tk_low == f"{cj}|{wk}|{stz}|{title}".lower():
                matched = it
                break
        if matched is None:
            if resolved_stanza:
                matched = next(
                    (it for it in actions if str(it.get("stanza_id") or "").strip() == resolved_stanza),
                    None,
                )
            elif tk:
                matched = next(
                    (it for it in actions if str(it.get("stanza_id") or "").strip() == tk),
                    None,
                )
        if matched is None and actions and (resolved_chat or resolved_window):
            parts = [p.strip() for p in tk.split("|") if p.strip()]
            needle = (parts[-1] if len(parts) >= 2 else tk).lower()
            matched = next(
                (it for it in actions if needle and needle in str(it.get("title") or "").lower()),
                actions[0],
            )
        if matched is not None:
            structured_item = matched
            resolved_chat = resolved_chat or str(matched.get("chat_jid") or "") or None
            resolved_stanza = resolved_stanza or str(matched.get("stanza_id") or "") or None
            resolved_window = resolved_window or str(matched.get("window_key") or "") or None
            label = f"Action: {matched.get('title') or tk}"
            context_lines.append(
                f"Action [{matched.get('kind')}]: {matched.get('title')} "
                f"(due_or_start={matched.get('due_or_start')}, owner={matched.get('owner')}, "
                f"location={matched.get('location')}, notes={matched.get('notes')})"
            )
            if resolved_chat and resolved_stanza:
                rows, enrich_map = _pull_surrounding_messages(
                    reader, resolved_chat, resolved_stanza, radius=3
                )
                context_lines.extend(
                    _format_messages_lines(
                        reader, resolved_chat, rows, enrich_map, target_stanza=resolved_stanza
                    )
                )
                source_refs.append({"chat_jid": resolved_chat, "stanza_id": resolved_stanza})

    elif tt == "minutes":
        sub_section: str | None = None
        sub_idx = 0
        parent_annot_key: str | None = None
        if "|" in tk:
            parts = [p.strip() for p in tk.split("|")]
            if parts[0] and "@" in parts[0] and not resolved_chat:
                resolved_chat = parts[0]
            if len(parts) > 1 and parts[1] and not resolved_window:
                resolved_window = parts[1]
            if len(parts) > 2 and parts[2]:
                sub_section = parts[2]
                if parts[0] and len(parts) > 1 and parts[1]:
                    parent_annot_key = f"{parts[0]}|{parts[1]}"
            if len(parts) > 3 and parts[3]:
                try:
                    sub_idx = int(parts[3])
                except ValueError:
                    sub_idx = 0
        else:
            split_chat, split_wk = _split_composite_key(tk, require_at_prefix=True)
            if not resolved_chat and split_chat:
                resolved_chat = split_chat
            resolved_window = resolved_window or (split_wk if split_chat or resolved_chat else None)
        req_engine = (engine or "").strip()
        matched = None
        if req_engine and resolved_chat:
            te = reader.get_thread_enrichments(
                resolved_chat, task="minutes", window_key=resolved_window
            )
            chat_meta = reader.get_chat(resolved_chat)
            cname = (chat_meta or {}).get("display_name") or resolved_chat
            for win in te.get("windows") or []:
                for e in (win.get("tasks") or {}).get("minutes") or []:
                    if str(e.get("engine") or "") == req_engine:
                        matched = {
                            "chat_jid": resolved_chat,
                            "chat_name": cname,
                            "window_key": win.get("window_key"),
                            "task": "minutes",
                            **e,
                        }
                        break
                if matched is not None:
                    break
        if matched is None:
            entries = reader.list_thread_enrichments(
                task="minutes", chat_jid=resolved_chat, window_key=resolved_window, limit=20
            )
            matched = entries[0] if entries else None
        if matched is not None:
            resolved_chat = resolved_chat or str(matched.get("chat_jid") or "") or None
            resolved_window = resolved_window or str(matched.get("window_key") or "") or None
            data = matched.get("data") if isinstance(matched.get("data"), dict) else {}
            mtitle = data.get("title") or resolved_window or tk
            sel_text = ""
            sel_sids: list[str] = []
            if sub_section in _SECTION_LABELS:
                sel_text, sel_sids, _ = _extract_subitem(
                    data, str(matched.get("text") or ""), sub_section, sub_idx
                )
            if sel_text and sub_section is not None:
                sec_label = _SECTION_LABELS[sub_section]
                label = f"Minutes ({sec_label}): {sel_text[:60]}"
                structured_item = {
                    **matched,
                    "selected_section": sub_section,
                    "selected_index": sub_idx,
                    "selected_text": sel_text,
                    "selected_stanza_ids": sel_sids,
                }
                context_lines.append(
                    f"Selected Minutes ({sec_label}) for {matched.get('chat_name')} [{matched.get('window_key')}]: {sel_text}"
                )
                if resolved_chat:
                    for sid in sel_sids[:3]:
                        rows, enrich_map = _pull_surrounding_messages(
                            reader, resolved_chat, sid, radius=2
                        )
                        if rows:
                            context_lines.extend(
                                _format_messages_lines(
                                    reader, resolved_chat, rows, enrich_map, target_stanza=sid
                                )
                            )
                        source_refs.append({"chat_jid": resolved_chat, "stanza_id": sid})
                    if not sel_sids:
                        source_refs.append(
                            {"chat_jid": resolved_chat, "window_key": resolved_window}
                        )
                parent_summary = str(data.get("summary") or matched.get("text") or "")[:300]
                context_lines.append(
                    f"Parent Minutes [{matched.get('window_key')}]: {mtitle} — {parent_summary}"
                )
            else:
                structured_item = matched
                label = f"Minutes: {mtitle}"
                context_lines.append(
                    f"Minutes for {matched.get('chat_name')} [{matched.get('window_key')}]: {matched.get('text')}"
                )
                if resolved_chat:
                    source_refs.append(
                        {"chat_jid": resolved_chat, "window_key": resolved_window}
                    )

    elif tt in ("topic", "briefing"):
        sub_section = None
        sub_idx = 0
        parent_annot_key = None
        if tt == "briefing":
            if "|" in tk:
                parts = [p.strip() for p in tk.split("|")]
                tid = parts[0] or tk
                if len(parts) > 1 and parts[1] and not resolved_window:
                    resolved_window = parts[1]
                if len(parts) > 2 and parts[2]:
                    sub_section = parts[2]
                    if parts[0] and len(parts) > 1 and parts[1]:
                        parent_annot_key = f"{parts[0]}|{parts[1]}"
                if len(parts) > 3 and parts[3]:
                    try:
                        sub_idx = int(parts[3])
                    except ValueError:
                        sub_idx = 0
            else:
                split_tid, split_wk = _split_composite_key(tk, require_at_prefix=False)
                tid = split_tid or tk
                if not resolved_window and split_tid:
                    resolved_window = split_wk
        else:
            tid = tk
        detail = reader.get_topic_detail(tid)
        if detail is not None:
            topic_obj = detail.get("topic") or {}
            briefings = detail.get("briefings") or []
            selected_briefing = None
            if briefings:
                if resolved_window:
                    selected_briefing = next(
                        (b for b in briefings if b.get("window_key") == resolved_window),
                        briefings[0],
                    )
                else:
                    selected_briefing = briefings[0]
                    if tt == "briefing":
                        resolved_window = str(selected_briefing.get("window_key") or "") or None
            structured_item = (
                dict(selected_briefing) if (tt == "briefing" and selected_briefing is not None) else detail
            )
            tname = topic_obj.get("name") or tid
            sel_text = ""
            sel_refs: list[dict[str, str]] = []
            if tt == "briefing" and selected_briefing is not None and sub_section in _SECTION_LABELS:
                b_data = (
                    selected_briefing.get("data")
                    if isinstance(selected_briefing.get("data"), dict)
                    else selected_briefing
                )
                sel_text, _, sel_refs = _extract_subitem(
                    b_data, str(selected_briefing.get("text") or ""), sub_section, sub_idx
                )
            if sel_text and sub_section is not None and selected_briefing is not None:
                sec_label = _SECTION_LABELS[sub_section]
                label = f"Briefing ({sec_label}): {sel_text[:60]}"
                structured_item = {
                    **selected_briefing,
                    "selected_section": sub_section,
                    "selected_index": sub_idx,
                    "selected_text": sel_text,
                }
                context_lines.append(
                    f"Selected Briefing ({sec_label}) [{selected_briefing.get('window_key')}]: {sel_text}"
                )
                for ref in sel_refs[:2]:
                    rcj = ref.get("chat_jid") or ""
                    rstz = ref.get("stanza_id") or ""
                    if rcj and rstz:
                        rows, enrich_map = _pull_surrounding_messages(
                            reader, rcj, rstz, radius=2
                        )
                        if rows:
                            context_lines.extend(
                                _format_messages_lines(
                                    reader, rcj, rows, enrich_map, target_stanza=rstz
                                )
                            )
                        source_refs.append({"chat_jid": rcj, "stanza_id": rstz})
                    elif rcj:
                        source_refs.append({"chat_jid": rcj})
            else:
                label = (
                    f"Briefing: {tname} ({resolved_window})"
                    if tt == "briefing" and resolved_window
                    else f"{'Briefing' if tt == 'briefing' else 'Topic'}: {tname}"
                )
            context_lines.append(
                f"Topic [{topic_obj.get('kind')}]: {tname} — {topic_obj.get('summary')}"
            )
            for c in topic_obj.get("chats") or []:
                context_lines.append(
                    f"Linked chat: {c.get('chat_name')} ({c.get('chat_jid')}, role={c.get('role')})"
                )
                source_refs.append({"chat_jid": str(c.get("chat_jid") or "")})
            if selected_briefing:
                context_lines.append(
                    f"Briefing [{selected_briefing.get('window_key')}]: {selected_briefing.get('text')}"
                )
            for act in (detail.get("actions") or {}).get("items", [])[:8]:
                context_lines.append(
                    f"Topic action [{act.get('kind')}]: {act.get('title')} (due={act.get('due_or_start')})"
                )
            for rcpt in (detail.get("receipts") or {}).get("items", [])[:8]:
                context_lines.append(
                    f"Topic receipt: {rcpt.get('merchant')} {rcpt.get('currency')} {rcpt.get('total')} ({rcpt.get('date')})"
                )

    elif tt == "profile":
        resolved_chat = resolved_chat or tk
        profiles = reader.list_chat_profiles(limit=5000).get("items", [])
        prof = next((p for p in profiles if p.get("chat_jid") == resolved_chat), None)
        chat_meta = reader.get_chat(resolved_chat)
        chat_name = (prof or {}).get("chat_name") or (chat_meta or {}).get("display_name") or resolved_chat
        label = f"Profile: {chat_name}"
        structured_item = prof or chat_meta
        if prof:
            context_lines.append(
                f"Profile for {chat_name} ({resolved_chat}): category={prof.get('category')}, "
                f"relevance={prof.get('relevance')}, summary={prof.get('summary')}, "
                f"entities={', '.join(str(e) for e in prof.get('entities') or [])}, "
                f"rationale={prof.get('rationale')}"
            )
            source_refs.append({"chat_jid": resolved_chat})
        elif chat_meta:
            context_lines.append(f"Chat: {chat_name} ({resolved_chat})")
            source_refs.append({"chat_jid": resolved_chat})

    annotations = _merge_annotations(
        vault_dir,
        target_type=tt,
        target_key=tk,
        chat_jid=resolved_chat,
        parent_key=parent_annot_key if tt in ("minutes", "briefing") else None,
    )
    if not context_lines:
        context_lines.append(f"Target ({tt}): {tk} (no indexed records found)")

    return {
        "target_type": tt,
        "target_key": tk,
        "label": label,
        "chat_jid": resolved_chat,
        "stanza_id": resolved_stanza,
        "window_key": resolved_window,
        "sha256": resolved_sha,
        "source_refs": source_refs,
        "context_text": "\n".join(context_lines),
        "annotations": annotations,
        "structured_item": structured_item,
    }


def build_contextual_prompts(
    action: str, ctx: dict[str, Any], user_prompt: str = ""
) -> tuple[str, str]:
    """Build (system_prompt, user_prompt) placing user annotations in a highest-priority block."""
    act = str(action or "").strip()
    if act not in CONTEXTUAL_ACTIONS:
        raise ValueError(f"action must be one of {CONTEXTUAL_ACTIONS}; got {action!r}")

    schema_str, default_req = _ACTION_SCHEMAS[act]
    system_prompt = (
        "You are a private, strictly local personal WhatsApp archive assistant. "
        "Obey the HIGHEST-PRIORITY USER NOTES & CORRECTIONS block above any automated summaries, "
        "OCR text, or raw messages whenever a user note clarifies or corrects a fact. "
        "Never invent facts, dates, amounts, or citations not present in the context or user notes.\n\n"
        f"Respond ONLY with one valid JSON object matching this schema:\n{schema_str}"
    )

    annotations = ctx.get("annotations") or []
    annot_lines: list[str] = []
    for a in annotations:
        tags = ", ".join(str(t) for t in (a.get("tags") or []))
        tag_suffix = f" [tags: {tags}]" if tags else ""
        annot_lines.append(
            f"- [{a.get('kind', 'context')}] ({a.get('target_type')}:{a.get('target_key')}) "
            f"{a.get('note_text', '')}{tag_suffix}"
        )
    notes_block = "\n".join(annot_lines) if annot_lines else "(none)"

    req_text = str(user_prompt or "").strip() or default_req
    full_user_prompt = (
        "=== HIGHEST-PRIORITY USER NOTES & CORRECTIONS ===\n"
        f"{notes_block}\n\n"
        f"=== TARGET CONTEXT ({ctx.get('target_type')}: {ctx.get('label')}) ===\n"
        f"{ctx.get('context_text', '')}\n\n"
        "=== USER REQUEST ===\n"
        f"{req_text}"
    )
    return system_prompt, full_user_prompt


def _redact_secret(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def call_openai_compatible(
    settings: AppSettings,
    system_prompt: str,
    user_prompt: str,
    *,
    timeout_s: float = 60.0,
) -> dict[str, Any]:
    """Call an OpenAI-compatible /chat/completions endpoint with strict loopback/cloud opt-in guard."""
    base_url = str(settings.ai_base_url or "").strip().rstrip("/")
    if not base_url:
        raise ValueError("ai_base_url must be configured for openai-compatible provider.")
    parsed = urlparse(base_url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid ai_base_url: {base_url!r}")
    if not is_loopback_url(base_url) and not settings.ai_allow_cloud:
        raise PermissionError("Cloud endpoints require explicit opt-in (ai_allow_cloud=true).")

    endpoint = base_url if base_url.endswith("/chat/completions") else f"{base_url}/chat/completions"
    model = str(settings.ai_model or "").strip() or "gpt-4o-mini"
    api_key = str(settings.ai_api_key or "").strip() or os.environ.get("OPENAI_API_KEY", "").strip()

    body = json.dumps(
        {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.0,
        },
        ensure_ascii=False,
    ).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw_bytes = resp.read()
    except urllib.error.HTTPError as exc:
        err_detail = ""
        try:
            err_detail = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            err_detail = ""
        msg = f"OpenAI-compatible endpoint returned HTTP {exc.code}"
        if err_detail:
            msg = f"{msg}: {_redact_secret(err_detail, api_key)}"
        raise RuntimeError(msg) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(
            f"OpenAI-compatible request failed: {_redact_secret(str(exc), api_key)}"
        ) from None

    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Invalid JSON from OpenAI-compatible endpoint: {exc}") from None

    choices = payload.get("choices") if isinstance(payload, dict) else None
    if not isinstance(choices, list) or not choices:
        raise RuntimeError("OpenAI-compatible response missing choices.")
    msg_obj = choices[0].get("message") if isinstance(choices[0], dict) else None
    content = msg_obj.get("content") if isinstance(msg_obj, dict) else ""
    if isinstance(content, list):
        content_text = "\n".join(
            str(part.get("text") or "") for part in content if isinstance(part, dict)
        ).strip()
    else:
        content_text = str(content or "").strip()

    return {
        "engine": "openai-compatible",
        "model": str(payload.get("model") or model),
        "text": content_text,
        "data_json": extract_json_object(content_text),
    }


def _invoke_provider_fn(
    provider_fn: Callable[..., Any],
    *,
    action: str,
    system_prompt: str,
    user_prompt: str,
    settings: AppSettings,
    ctx: dict[str, Any],
) -> Any:
    sig = inspect.signature(provider_fn)
    params = sig.parameters
    accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if accepts_kwargs:
        return provider_fn(
            action=action,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            settings=settings,
            context=ctx,
        )
    kw: dict[str, Any] = {}
    avail = {
        "action": action,
        "system_prompt": system_prompt,
        "user_prompt": user_prompt,
        "settings": settings,
        "context": ctx,
        "ctx": ctx,
    }
    for name in params:
        if name in avail:
            kw[name] = avail[name]
    if kw:
        return provider_fn(**kw)
    return provider_fn(system_prompt, user_prompt)


def _normalize_action_result(
    action: str,
    raw_text: str,
    parsed: dict[str, Any] | None,
    *,
    ctx: dict[str, Any],
    settings: AppSettings,
) -> dict[str, Any]:
    obj = dict(parsed) if isinstance(parsed, dict) else {}
    if action == "ask":
        citations = obj.get("citations") if isinstance(obj.get("citations"), list) else []
        res: dict[str, Any] = {
            "answer": str(obj.get("answer") or raw_text or "").strip(),
            "citations": [str(c) for c in citations if str(c).strip()],
        }
    elif action == "summarize":
        kps = obj.get("key_points") if isinstance(obj.get("key_points"), list) else []
        citations = obj.get("citations") if isinstance(obj.get("citations"), list) else []
        res = {
            "answer": str(obj.get("answer") or obj.get("summary") or raw_text or "").strip(),
            "key_points": [str(k) for k in kps if str(k).strip()],
            "citations": [str(c) for c in citations if str(c).strip()],
        }
    elif action == "extract_event":
        title = str(obj.get("title") or "").strip()
        start = str(obj.get("start") or "").strip() or None
        end = str(obj.get("end") or "").strip() or None
        all_day = bool(obj.get("all_day", False))
        location = str(obj.get("location") or "").strip()
        notes = str(obj.get("notes") or "").strip()
        res = {
            "title": title,
            "start": start,
            "end": end,
            "all_day": all_day,
            "location": location,
            "notes": notes,
        }
        if title and start:
            try:
                build_ics_event(
                    title=title,
                    start=start,
                    end=end,
                    all_day=all_day,
                    location=location,
                    description=notes,
                    uid_seed=f"{ctx.get('target_type')}:{ctx.get('target_key')}",
                )
                qs = {
                    "title": title,
                    "start": start,
                    "all_day": "1" if all_day else "0",
                    "uid_seed": f"{ctx.get('target_type')}:{ctx.get('target_key')}",
                }
                if end:
                    qs["end"] = end
                if location:
                    qs["location"] = location
                if notes:
                    qs["description"] = notes
                res["ics_url"] = f"/api/calendar/event.ics?{urlencode(qs)}"
            except ValueError:
                pass
    elif action == "extract_task":
        title = str(obj.get("title") or "").strip()
        due = str(obj.get("due") or "").strip() or None
        notes = str(obj.get("notes") or "").strip()
        res = {
            "title": title,
            "due": due,
            "notes": notes,
        }
        if title:
            res["reminder_payload"] = build_reminder_payload(
                title=title,
                due=due,
                notes=notes,
                shortcut_name=settings.reminders_shortcut_name,
            )
    else:  # extract_receipt
        res = {
            "merchant": str(obj.get("merchant") or "").strip(),
            "date": str(obj.get("date") or "").strip() or None,
            "currency": str(obj.get("currency") or "").strip(),
            "total": str(obj.get("total") if obj.get("total") is not None else "").strip(),
            "payer": str(obj.get("payer") or "").strip(),
            "category": str(obj.get("category") or "other").strip(),
            "summary": str(obj.get("summary") or "").strip(),
        }

    res["source_refs"] = ctx.get("source_refs") or []
    res["chat_jid"] = ctx.get("chat_jid")
    res["stanza_id"] = ctx.get("stanza_id")
    return res


def run_contextual_action(
    vault_dir: Path,
    overlay_dir: Path | None,
    settings: AppSettings,
    *,
    action: str,
    target_type: str,
    target_key: str,
    prompt: str = "",
    chat_jid: str | None = None,
    stanza_id: str | None = None,
    window_key: str | None = None,
    sha256: str | None = None,
    engine: str | None = None,
    provider_fn: Callable[..., Any] | None = None,
    mlx_lock: MlxResourceLock | None = None,
) -> dict[str, Any]:
    """Run one contextual AI action against read-only vault data and user annotations."""
    act = str(action or "").strip()
    if act not in CONTEXTUAL_ACTIONS:
        raise ValueError(f"action must be one of {CONTEXTUAL_ACTIONS}; got {action!r}")

    provider = str(settings.ai_provider or "apple-fm-26").strip()
    is_cloud = (
        provider == "openai-compatible"
        and bool(str(settings.ai_base_url or "").strip())
        and not is_loopback_url(settings.ai_base_url)
    )
    if provider_fn is None and provider == "openai-compatible" and is_cloud and not settings.ai_allow_cloud:
        raise PermissionError("Cloud endpoints require explicit opt-in (ai_allow_cloud=true).")

    t0 = time.monotonic()
    with LayeredVaultReader(vault_dir, overlay_dir) as reader:
        ctx = resolve_target_context(
            reader,
            vault_dir,
            target_type=target_type,
            target_key=target_key,
            chat_jid=chat_jid,
            stanza_id=stanza_id,
            window_key=window_key,
            sha256=sha256,
            engine=engine,
        )

    sys_prompt, usr_prompt = build_contextual_prompts(act, ctx, prompt)
    used_model = str(settings.ai_model or "").strip()
    raw_text = ""
    parsed_json: dict[str, Any] | None = None

    if provider_fn is not None:
        resp = _invoke_provider_fn(
            provider_fn,
            action=act,
            system_prompt=sys_prompt,
            user_prompt=usr_prompt,
            settings=settings,
            ctx=ctx,
        )
        if isinstance(resp, dict):
            raw_text = str(resp.get("text") or "").strip()
            if isinstance(resp.get("data_json"), dict):
                parsed_json = resp["data_json"]
            elif not raw_text:
                parsed_json = resp
            if resp.get("model"):
                used_model = str(resp["model"])
        else:
            raw_text = str(resp or "").strip()
    elif provider == "apple-fm-26":
        used_model = used_model or "apple-fm-26"
        binary = ensure_apple_adapter_binary()
        results, errors = run_jsonl_adapter(
            [str(binary), "--engine-id", "apple-fm-26"],
            [
                {
                    "task": "contextual_qa",
                    "action": act,
                    "system_prompt": sys_prompt,
                    "user_prompt": usr_prompt,
                }
            ],
        )
        if errors or not results:
            err_msg = (errors[0].get("error") if errors else None) or "Apple FoundationModels failed."
            raise RuntimeError(str(err_msg))
        raw_text = str(results[0].get("text") or "").strip()
        if isinstance(results[0].get("data_json"), dict) and results[0]["data_json"]:
            parsed_json = results[0]["data_json"]
    elif provider == "mlx-local":
        engine = used_model or DEFAULT_LLM_ENGINE
        if engine not in LLM_ENGINE_MODELS:
            raise ValueError(f"Unsupported local MLX model: {engine!r}")
        rt = find_mlx_llm_runtime(engine)
        if rt is None:
            raise RuntimeError(f"Offline mlx_lm runtime or cached model not found for {engine}.")
        py_exe, model_dir = rt
        used_model = engine
        lock = mlx_lock if mlx_lock is not None else get_mlx_lock()
        with lock.acquire("interactive"):
            results, errors = run_jsonl_adapter(
                [py_exe, str(_llm_adapter_script()), "--engine-id", engine, "--model-path", model_dir],
                [
                    {
                        "task": "contextual_qa",
                        "action": act,
                        "system_prompt": sys_prompt,
                        "user_prompt": usr_prompt,
                    }
                ],
                extra_env={
                    "HF_HUB_OFFLINE": "1",
                    "TRANSFORMERS_OFFLINE": "1",
                    "KMP_DUPLICATE_LIB_OK": "TRUE",
                },
            )
        if errors or not results:
            err_msg = (errors[0].get("error") if errors else None) or "Local MLX LLM failed."
            raise RuntimeError(str(err_msg))
        raw_text = str(results[0].get("text") or "").strip()
        if isinstance(results[0].get("data_json"), dict):
            parsed_json = results[0]["data_json"]
    elif provider == "openai-compatible":
        resp = call_openai_compatible(settings, sys_prompt, usr_prompt)
        used_model = str(resp.get("model") or used_model)
        raw_text = str(resp.get("text") or "").strip()
        parsed_json = resp.get("data_json") if isinstance(resp.get("data_json"), dict) else None
    else:
        raise ValueError(f"Unsupported ai_provider: {provider!r}")

    if not parsed_json and raw_text:
        parsed_json = extract_json_object(raw_text)

    result = _normalize_action_result(act, raw_text, parsed_json, ctx=ctx, settings=settings)
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    return {
        "ok": True,
        "provider": provider,
        "model": used_model or provider,
        "is_cloud": is_cloud,
        "action": act,
        "target": {
            "target_type": ctx["target_type"],
            "target_key": ctx["target_key"],
            "label": ctx["label"],
            "chat_jid": ctx["chat_jid"],
            "stanza_id": ctx["stanza_id"],
            "window_key": ctx["window_key"],
            "sha256": ctx["sha256"],
        },
        "result": result,
        "annotations_used": ctx["annotations"],
        "elapsed_ms": elapsed_ms,
    }
