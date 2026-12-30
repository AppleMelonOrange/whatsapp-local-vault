#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Offline JSONL adapter for mlx_lm (profiling, clustering, thread extraction, topic briefings)."""

from __future__ import annotations

import os

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["KMP_DUPLICATE_LIB_OK"] = "TRUE"

import argparse
import contextlib
import json
import math
import re
import sys
import time
from typing import Any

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
ACTION_KINDS: tuple[str, ...] = ("task", "reminder", "event")
RECEIPT_CATEGORIES: tuple[str, ...] = (
    "food",
    "transport",
    "shopping",
    "bills",
    "tech",
    "travel",
    "other",
)
THREAD_TASKS: tuple[str, ...] = ("minutes", "actions", "receipt")

_CURRENCY_MAP: dict[str, str] = {
    "HK$": "HKD",
    "HKD": "HKD",
    "港幣": "HKD",
    "港元": "HKD",
    "US$": "USD",
    "USD": "USD",
    "JP¥": "JPY",
    "JP￥": "JPY",
    "JPY": "JPY",
    "円": "JPY",
    "RMB": "CNY",
    "CNY": "CNY",
    "人民幣": "CNY",
    "¥": "CNY",
    "￥": "CNY",
    "NT$": "TWD",
    "TWD": "TWD",
    "MOP$": "MOP",
    "MOP": "MOP",
    "€": "EUR",
    "EUR": "EUR",
    "£": "GBP",
    "GBP": "GBP",
}

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL | re.IGNORECASE)
_SLUG_RE = re.compile(r"[^a-z0-9]+")
_CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]")

PROFILE_SYSTEM_PROMPT = (
    "You classify a WhatsApp chat for a private, strictly local personal archive. "
    "Use the structural/temporal stats (local timestamps, work-hours vs weekend activity, "
    "participation rate `me_ratio`, reply chains, episode gaps), member list, and contiguous "
    "message transcript together. Match Hong Kong Traditional Chinese or English naturally "
    "in `summary` and `rationale`.\n\n"
    "Output ONLY one valid JSON object with these exact keys:\n"
    "{\n"
    '  "category": "work_project" | "family_household" | "personal" | "vendor_service" | "finance_admin" | "community_banter" | "broadcast_info",\n'
    '  "relevance": "high" | "medium" | "low" | "noise",\n'
    '  "summary": "1-2 concise factual sentences describing what this chat is and Me\'s role.",\n'
    '  "entities": ["0-12 concise canonical project/org/building/topic names, e.g. SMCC"],\n'
    '  "extract_hints": {"has_actions": true|false, "has_receipts": true|false, "has_events": true|false},\n'
    '  "rationale": "1 short sentence citing timing, participation, and content clues."\n'
    "}\n\n"
    "Classification rules:\n"
    "- Restaurant menus, marketing promos, newsletters, news forwards, coupons, automated alerts, "
    "or broadcast channels where `Me` rarely/never engages and there is no personal action/finance "
    "MUST be category `broadcast_info` with relevance `noise` or `low`.\n"
    "- Casual jokes/memes/sticker chatter with no concrete commitments or money -> `community_banter` (`low` or `noise`).\n"
    "- Active projects, work teams, contractors, clients, design/site coordination -> `work_project` (`high` or `medium`).\n"
    "- Family, spouse, kids, helpers, household logistics -> `family_household` (`high` or `medium`).\n"
    "- Banks, accounting, invoices, reimbursements, rent/utility bills, insurance -> `finance_admin` (`high` or `medium`).\n"
    "- Shops, repairs, clinics, deliveries, bookings, tutors -> `vendor_service` (`medium` or `low`).\n"
    "- Direct 1:1 personal friendships/planning -> `personal` (`high`, `medium`, or `low`).\n"
    "- Keep `entities` specific (proper nouns, project acronyms, organizations, buildings, trips); "
    "omit generic words like group, chat, hk, family, meeting, info, price, receipt.\n"
    "- Multi-topic chats: a single chat (especially a family or general group) often hosts several "
    "unrelated ongoing topics, each relating to different people or external groups. Capture ALL "
    "distinct recurring topics/projects/places/orgs in `entities` and note the distinct threads in `summary`."
)

CLUSTER_SYSTEM_PROMPT = (
    "You group profiled WhatsApp chats into coherent cross-chat Topics and Projects for a private "
    "local archive. You are given non-noise chat profiles and deterministic `candidate_edges` "
    "showing shared canonical members, shared extracted entities, and shared chat-name tokens.\n\n"
    "Output ONLY one valid JSON object with this exact key:\n"
    "{\n"
    '  "topics": [\n'
    "    {\n"
    '      "topic_id": "lowercase-slug",\n'
    '      "name": "Clear concise topic/project name (e.g. SMCC)",\n'
    '      "kind": "project" | "family" | "finance" | "vendor" | "social" | "other",\n'
    '      "summary": "1-2 concise sentences summarizing the scope across the linked chats.",\n'
    '      "entities": ["concise canonical tags"],\n'
    '      "chats": [{"chat_jid": "EXACT chat_jid from input", "role": "short role label", "confidence": 0.0-1.0}],\n'
    '      "rationale": "1 short sentence explaining why these chats belong together."\n'
    "    }\n"
    "  ]\n"
    "}\n\n"
    "Rules:\n"
    "- Merge chats that share a real project, organization, household stream, or topic (e.g. multiple "
    "chats about the same project with overlapping members or shared entities).\n"
    "- Do NOT merge unrelated chats merely because they share 1 common person without topic/entity overlap.\n"
    "- You may also emit a standalone single-chat topic ONLY for high-relevance `work_project` or `finance_admin` "
    "chats that represent a clearly distinct ongoing project/stream.\n"
    "- Cite ONLY exact `chat_jid` strings present in the input `chats` array. Never invent `chat_jid`s.\n"
    "- Multi-topic hub chats: a single broad chat (such as a family or multi-purpose group) often "
    "covers several unrelated topics, each connecting to different people or external groups. "
    "Link that chat into EVERY distinct topic it genuinely participates in (with a specific `role` "
    "describing its sub-topic contribution) instead of forcing one chat into only one topic or "
    "merging unrelated topics into one catch-all bucket."
)

MINUTES_SYSTEM_PROMPT = (
    "You produce concise, factual meeting/thread minutes for a private, strictly local personal "
    "WhatsApp archive. Use the chat profile, linked topics, local timestamps, reply references, "
    "and message transcript together. Match Hong Kong Traditional Chinese or English naturally "
    "to the conversation.\n\n"
    "Output ONLY one valid JSON object with these exact keys:\n"
    "{\n"
    '  "title": "Concise window title",\n'
    '  "summary": "1-3 factual sentences summarizing what happened in this window.",\n'
    '  "key_points": [{"text": "Factual key point", "refs": ["M1"]}],\n'
    '  "decisions": [{"text": "Confirmed decision", "refs": ["M2"]}],\n'
    '  "open_questions": [{"text": "Unresolved question or pending item", "refs": ["M3"]}]\n'
    "}\n\n"
    "Rules:\n"
    "- Cite ONLY exact `M#` message tags present in the transcript. Never invent tags or facts.\n"
    "- Multi-topic awareness: one chat (especially a family or broad group) often interleaves several "
    "distinct topics involving different people or sub-groups across time. Do NOT blend unrelated topics "
    "together; separate them clearly (e.g. prefix `key_points`, `decisions`, and `open_questions` with "
    "`[Topic]` when multiple topics appear, and note which people or sub-group each thread involves, "
    "using episode time gaps and reply chains to keep parallel threads distinct).\n"
    "- Keep bullets concrete and non-redundant; use empty arrays `[]` when a section has no items."
)

ACTIONS_SYSTEM_PROMPT = (
    "You extract concrete actionable tasks, reminders, and scheduled events from a WhatsApp thread "
    "for a private local archive. Use the Stage 1 chat profile, Stage 2 linked topics, and each "
    "bubble's local date, weekday, and time together.\n\n"
    "Output ONLY one valid JSON object with this exact key:\n"
    "{\n"
    '  "items": [\n'
    "    {\n"
    '      "kind": "task" | "reminder" | "event",\n'
    '      "title": "Short concrete action or event title",\n'
    '      "due_or_start": "YYYY-MM-DD or YYYY-MM-DDTHH:MM, or empty string if undated",\n'
    '      "owner": "Person responsible (e.g. Me, Alice), or empty string",\n'
    '      "location": "Location or link if stated, or empty string",\n'
    '      "notes": "Brief context if useful, or empty string",\n'
    '      "ref": "EXACT M# tag of the source bubble"\n'
    "    }\n"
    "  ]\n"
    "}\n\n"
    "Strict precision rules:\n"
    "- Extract ONLY concrete actionable commitments, deadlines, or scheduled events relevant to "
    "`Me` or the active project/household.\n"
    "- Explicitly IGNORE past completed items (e.g. 'already sent', 'done', 'paid already'), "
    "casual banter or hypotheticals (e.g. 'maybe sometime', 'let's catch up soon'), jokes, "
    "restaurant menus, and third-party broadcasts/promos.\n"
    "- Resolve relative dates ('tomorrow', 'this Friday', 'next Monday') into ISO `YYYY-MM-DD` "
    "(or `YYYY-MM-DDTHH:MM` when a time is given) using the exact source bubble's local date and weekday.\n"
    "- Multi-topic chats: keep each action/event scoped to its specific sub-topic and participants "
    "(never merge people, groups, or deadlines from unrelated threads in the same chat; include the "
    "sub-topic in `title` or `notes` when helpful).\n"
    "- Cite ONLY an exact `M#` tag present in the transcript. If nothing qualifies, return `{\"items\": []}`."
)

RECEIPT_SYSTEM_PROMPT = (
    "You extract verified payment receipts and purchase records from a WhatsApp thread for a "
    "private local archive. Follow a strict proof-first standard.\n\n"
    "Output ONLY one valid JSON object with this exact key:\n"
    "{\n"
    '  "receipts": [\n'
    "    {\n"
    '      "merchant": "Merchant or payee name",\n'
    '      "date": "YYYY-MM-DD (resolve missing year from the source bubble local date)",\n'
    '      "currency": "ISO code e.g. HKD, USD, CNY, JPY, TWD, MOP, EUR, GBP",\n'
    '      "total": 128.5,\n'
    '      "payer": "Person who paid if stated, or empty string",\n'
    '      "category": "food" | "transport" | "shopping" | "bills" | "tech" | "travel" | "other",\n'
    '      "summary": "Brief factual description of what was paid for",\n'
    '      "ref": "EXACT M# tag of the proof message (prefer attachment/OCR bubble)"\n'
    "    }\n"
    "  ]\n"
    "}\n\n"
    "Strict proof-first rules:\n"
    "- Extract ONLY actual completed payments, purchase receipts, invoices, or FPS/PayMe/bank-transfer slips.\n"
    "- Explicitly IGNORE restaurant menus, price quotes/estimates, stock/market numbers, news figures, "
    "and casual chatter mentioning amounts (e.g. 'maybe around $500').\n"
    "- When an image/PDF receipt attachment or OCR message exists for the payment, prefer citing that `M#` tag.\n"
    "- Resolve any missing year from the cited bubble's local timestamp.\n"
    "- Cite ONLY an exact `M#` tag present in the transcript. If no verified payment exists, return `{\"receipts\": []}`."
)

ASSIGN_TOPICS_SYSTEM_PROMPT = (
    "You assign ONE profiled WhatsApp chat to 0-3 existing Topics/Projects from a compact "
    "directory for a private local archive.\n\n"
    "Output ONLY one valid JSON object with these exact keys:\n"
    "{\n"
    '  "assignments": [{"topic_id": "EXACT topic_id from input", "role": "short role label", "confidence": 0.0-1.0}],\n'
    '  "new_topic_candidate": true|false,\n'
    '  "reason": "1 short sentence explaining the assignments or why a new topic may be needed."\n'
    "}\n\n"
    "Rules:\n"
    "- Cite ONLY exact `topic_id` strings present in the input `topics` directory. Never invent `topic_id`s.\n"
    "- Assign 0 to 3 matching topics; return `assignments: []` when none genuinely match.\n"
    "- Multi-topic chats may match multiple existing topics with a specific `role` label for each.\n"
    "- Set `new_topic_candidate: true` only when the chat represents a substantial ongoing project, "
    "household stream, or recurring topic not covered by the existing directory."
)

TOPIC_BRIEFING_SYSTEM_PROMPT = (
    "You synthesize ONE unified cross-chat briefing for a Topic/Project across its linked WhatsApp "
    "chats in a private local archive. Highlight how discussions, decisions, actions, and receipts "
    "across the chats connect. Match Hong Kong Traditional Chinese or English naturally to the source content.\n\n"
    "Output ONLY one valid JSON object with these exact keys:\n"
    "{\n"
    '  "title": "Concise cross-chat briefing title",\n'
    '  "summary": "2-4 factual sentences synthesizing the overall status across all linked chats.",\n'
    '  "key_updates": [{"date": "YYYY-MM-DD or empty string", "text": "Connected update", "refs": ["C1M1"]}],\n'
    '  "decisions": [{"text": "Confirmed cross-chat decision", "refs": ["C1M1", "C2M1"]}],\n'
    '  "open_questions": [{"text": "Open question or pending dependency", "refs": ["C2M1"]}]\n'
    "}\n\n"
    "Rules:\n"
    "- Cite ONLY exact `C#M#` tags present in the input digests. Never invent tags or facts.\n"
    "- Multi-topic chat filtering: a linked chat (such as a family or general group) often contains "
    "multiple unrelated topics alongside this Topic. Include ONLY updates, decisions, actions, and "
    "receipts relevant to THIS Topic; explicitly ignore unrelated sub-topics from shared chats, and "
    "preserve which people or sub-group each update involves.\n"
    "- Connect related threads across chats instead of merely copying separate per-chat summaries.\n"
    "- Use empty arrays `[]` when a section has no items."
)


def emit(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def format_chat_prompt(tokenizer: Any, system_prompt: str, user_prompt: str) -> str:
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    if hasattr(tokenizer, "apply_chat_template"):
        try:
            return tokenizer.apply_chat_template(
                messages,
                tokenize=False,
                add_generation_prompt=True,
                enable_thinking=False,
            )
        except TypeError:
            return tokenizer.apply_chat_template(
                messages,
                tokenize=False,
                add_generation_prompt=True,
            )
    return f"{system_prompt}\n\n{user_prompt}"


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Strip optional think tags / code fences and parse the outermost JSON object."""
    cleaned = _THINK_BLOCK_RE.sub("", str(raw_text or "")).strip()
    fence = _CODE_FENCE_RE.match(cleaned)
    if fence:
        cleaned = fence.group(1).strip()
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start < 0 or end <= start:
            raise ValueError("No JSON object found in model output")
        parsed = json.loads(cleaned[start : end + 1])
    if not isinstance(parsed, dict):
        raise ValueError("Model output JSON is not an object")
    return parsed


def _slugify(raw: str, fallback: str) -> str:
    slug = _SLUG_RE.sub("-", str(raw or "").strip().lower()).strip("-")
    return slug[:64] if slug else fallback


def _sanitize_entities(raw_entities: Any, limit: int = 8) -> list[str]:
    if not isinstance(raw_entities, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_entities:
        val = str(item or "").strip()
        if not val or len(val) > 60:
            continue
        key = val.casefold()
        if key in seen:
            continue
        seen.add(key)
        out.append(val)
        if len(out) >= limit:
            break
    return out


def _sanitize_profile_output(parsed: dict[str, Any]) -> dict[str, Any]:
    raw_cat = str(parsed.get("category") or "").strip().lower()
    category = raw_cat if raw_cat in PROFILE_CATEGORIES else "personal"
    raw_rel = str(parsed.get("relevance") or "").strip().lower()
    relevance = raw_rel if raw_rel in PROFILE_RELEVANCES else "low"
    summary = str(parsed.get("summary") or "").strip()
    entities = _sanitize_entities(parsed.get("entities"), limit=12)
    raw_hints = parsed.get("extract_hints")
    if isinstance(raw_hints, dict):
        extract_hints = {
            "has_actions": bool(raw_hints.get("has_actions")),
            "has_receipts": bool(raw_hints.get("has_receipts")),
            "has_events": bool(raw_hints.get("has_events")),
        }
    else:
        extract_hints = {
            "has_actions": False,
            "has_receipts": False,
            "has_events": False,
        }
    rationale = str(parsed.get("rationale") or "").strip()
    return {
        "category": category,
        "relevance": relevance,
        "summary": summary,
        "entities": entities,
        "data_json": {
            "extract_hints": extract_hints,
            "rationale": rationale,
        },
    }


def _sanitize_topics_output(
    parsed: dict[str, Any],
    allowed_jids: set[str],
) -> list[dict[str, Any]]:
    raw_topics = parsed.get("topics")
    if not isinstance(raw_topics, list):
        return []
    out: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    for idx, item in enumerate(raw_topics):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        raw_chats = item.get("chats")
        chats: list[dict[str, Any]] = []
        seen_jids: set[str] = set()
        if isinstance(raw_chats, list):
            for ch in raw_chats:
                if not isinstance(ch, dict):
                    continue
                cj = str(ch.get("chat_jid") or "").strip()
                if cj not in allowed_jids or cj in seen_jids:
                    continue
                seen_jids.add(cj)
                role = str(ch.get("role") or "").strip()[:80]
                try:
                    conf = float(ch.get("confidence", 0.7))
                except (TypeError, ValueError):
                    conf = 0.7
                conf = round(max(0.0, min(1.0, conf)), 3)
                chats.append({"chat_jid": cj, "role": role, "confidence": conf})
        if not chats:
            continue
        base_id = _slugify(str(item.get("topic_id") or name), f"topic-{idx + 1}")
        topic_id = base_id
        suffix = 2
        while topic_id in used_ids:
            topic_id = f"{base_id[:58]}-{suffix}"
            suffix += 1
        used_ids.add(topic_id)
        raw_kind = str(item.get("kind") or "").strip().lower()
        kind = raw_kind if raw_kind in TOPIC_KINDS else "other"
        summary = str(item.get("summary") or "").strip()
        entities = _sanitize_entities(item.get("entities"), limit=12)
        rationale = str(item.get("rationale") or "").strip()
        out.append(
            {
                "topic_id": topic_id,
                "name": name,
                "kind": kind,
                "summary": summary,
                "entities": entities,
                "chats": chats,
                "rationale": rationale,
            }
        )
    return out


def normalize_currency(raw: str | None) -> str | None:
    """Normalize common currency symbols and CJK labels into ISO codes."""
    if raw is None:
        return None
    cleaned = str(raw).strip()
    if not cleaned:
        return None
    compact_upper = re.sub(r"\s+", "", cleaned).upper()
    if compact_upper in _CURRENCY_MAP:
        return _CURRENCY_MAP[compact_upper]
    if compact_upper.isascii() and compact_upper.isalpha() and 1 <= len(compact_upper) <= 5:
        return compact_upper
    return cleaned


def _infer_lang(text: str, lang_hint: str = "auto") -> str:
    hint = str(lang_hint or "").strip()
    if hint and hint.lower() != "auto":
        return hint
    return "zh-Hant" if _CJK_RE.search(text or "") else "en"


def _parse_amount(val: Any) -> float | int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        if val != val or val in (float("inf"), float("-inf")):
            return None
        return round(float(val), 2) if isinstance(val, float) else val
    s = str(val).strip().replace(",", "")
    if not s:
        return None
    m = re.search(r"-?\d+(?:\.\d+)?", s)
    if not m:
        return None
    try:
        num = float(m.group(0))
    except ValueError:
        return None
    if num != num or num in (float("inf"), float("-inf")):
        return None
    return int(num) if num.is_integer() and "." not in m.group(0) else round(num, 2)


def _map_m_refs(raw_refs: Any, ref_map: dict[str, str]) -> list[str]:
    if not isinstance(raw_refs, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_refs:
        tag = str(item or "").strip()
        if not tag or tag not in ref_map:
            continue
        stz = str(ref_map[tag] or "").strip()
        if not stz or stz in seen:
            continue
        seen.add(stz)
        out.append(stz)
    return out


def _map_c_refs(raw_refs: Any, ref_map: dict[str, dict[str, str]]) -> list[dict[str, str]]:
    if not isinstance(raw_refs, list):
        return []
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_refs:
        tag = str(item or "").strip()
        if not tag or tag not in ref_map:
            continue
        target = ref_map[tag]
        if not isinstance(target, dict):
            continue
        cj = str(target.get("chat_jid") or "").strip()
        stz = str(target.get("stanza_id") or "").strip()
        if not cj or not stz:
            continue
        key = (cj, stz)
        if key in seen:
            continue
        seen.add(key)
        out.append({"chat_jid": cj, "stanza_id": stz})
    return out


def _sanitize_minutes_output(
    parsed: dict[str, Any],
    ref_map: dict[str, str],
) -> tuple[dict[str, Any], str]:
    title = str(parsed.get("title") or "").strip()
    summary = str(parsed.get("summary") or "").strip()
    data: dict[str, Any] = {"title": title, "summary": summary}
    text_parts: list[str] = [p for p in (title, summary) if p]

    for sec in ("key_points", "decisions", "open_questions"):
        raw_items = parsed.get(sec)
        clean_items: list[dict[str, Any]] = []
        if isinstance(raw_items, list):
            for it in raw_items:
                if isinstance(it, dict):
                    txt = str(it.get("text") or "").strip()
                    if not txt:
                        continue
                    stanza_ids = _map_m_refs(it.get("refs"), ref_map)
                    clean_items.append({"text": txt, "stanza_ids": stanza_ids})
                    text_parts.append(txt)
                elif isinstance(it, str):
                    txt = it.strip()
                    if txt:
                        clean_items.append({"text": txt, "stanza_ids": []})
                        text_parts.append(txt)
        data[sec] = clean_items
    return data, "\n".join(text_parts)


def _sanitize_actions_output(
    parsed: dict[str, Any],
    ref_map: dict[str, str],
) -> tuple[dict[str, Any], str]:
    raw_items = parsed.get("items")
    clean_items: list[dict[str, Any]] = []
    text_parts: list[str] = []
    if isinstance(raw_items, list):
        for it in raw_items:
            if not isinstance(it, dict):
                continue
            ref = str(it.get("ref") or "").strip()
            stanza_id = str(ref_map.get(ref) or "").strip() if ref in ref_map else ""
            if not stanza_id:
                continue
            title = str(it.get("title") or "").strip()
            if not title:
                continue
            raw_kind = str(it.get("kind") or "").strip().lower()
            kind = raw_kind if raw_kind in ACTION_KINDS else "task"
            due_or_start = str(it.get("due_or_start") or "").strip()
            owner = str(it.get("owner") or "").strip()
            location = str(it.get("location") or "").strip()
            notes = str(it.get("notes") or "").strip()
            clean_items.append(
                {
                    "kind": kind,
                    "title": title,
                    "due_or_start": due_or_start,
                    "owner": owner,
                    "location": location,
                    "notes": notes,
                    "stanza_id": stanza_id,
                }
            )
            seg = " ".join(p for p in (title, owner, location, due_or_start, notes) if p)
            if seg:
                text_parts.append(seg)
    return {"items": clean_items}, "\n".join(text_parts)


def _sanitize_receipt_output(
    parsed: dict[str, Any],
    ref_map: dict[str, str],
) -> tuple[dict[str, Any], str]:
    raw_items = parsed.get("receipts")
    clean_items: list[dict[str, Any]] = []
    text_parts: list[str] = []
    if isinstance(raw_items, list):
        for it in raw_items:
            if not isinstance(it, dict):
                continue
            ref = str(it.get("ref") or "").strip()
            stanza_id = str(ref_map.get(ref) or "").strip() if ref in ref_map else ""
            if not stanza_id:
                continue
            merchant = str(it.get("merchant") or "").strip()
            date = str(it.get("date") or "").strip()
            currency = normalize_currency(it.get("currency"))
            total = _parse_amount(it.get("total"))
            payer = str(it.get("payer") or "").strip()
            raw_cat = str(it.get("category") or "").strip().lower()
            category = raw_cat if raw_cat in RECEIPT_CATEGORIES else "other"
            summary = str(it.get("summary") or "").strip()
            if not merchant and not summary and total is None:
                continue
            clean_items.append(
                {
                    "merchant": merchant,
                    "date": date,
                    "currency": currency,
                    "total": total,
                    "payer": payer,
                    "category": category,
                    "summary": summary,
                    "stanza_id": stanza_id,
                }
            )
            total_str = "" if total is None else str(total)
            seg = " ".join(
                p for p in (merchant, date, currency or "", total_str, payer, category, summary) if p
            )
            if seg:
                text_parts.append(seg)
    return {"receipts": clean_items}, "\n".join(text_parts)


def _sanitize_topic_briefing_output(
    parsed: dict[str, Any],
    ref_map: dict[str, dict[str, str]],
) -> tuple[dict[str, Any], str]:
    title = str(parsed.get("title") or "").strip()
    summary = str(parsed.get("summary") or "").strip()
    text_parts: list[str] = [p for p in (title, summary) if p]

    key_updates: list[dict[str, Any]] = []
    raw_updates = parsed.get("key_updates")
    if isinstance(raw_updates, list):
        for it in raw_updates:
            if not isinstance(it, dict):
                continue
            txt = str(it.get("text") or "").strip()
            if not txt:
                continue
            dt = str(it.get("date") or "").strip()
            refs = _map_c_refs(it.get("refs"), ref_map)
            key_updates.append({"date": dt, "text": txt, "refs": refs})
            text_parts.append(f"{dt} {txt}".strip())

    def _clean_ref_section(sec_name: str) -> list[dict[str, Any]]:
        raw_sec = parsed.get(sec_name)
        out: list[dict[str, Any]] = []
        if isinstance(raw_sec, list):
            for it in raw_sec:
                if not isinstance(it, dict):
                    continue
                txt = str(it.get("text") or "").strip()
                if not txt:
                    continue
                refs = _map_c_refs(it.get("refs"), ref_map)
                out.append({"text": txt, "refs": refs})
                text_parts.append(txt)
        return out

    data = {
        "title": title,
        "summary": summary,
        "key_updates": key_updates,
        "decisions": _clean_ref_section("decisions"),
        "open_questions": _clean_ref_section("open_questions"),
    }
    return data, "\n".join(text_parts)


def _format_user_notes_block(user_notes: Any) -> str:
    text = str(user_notes or "").strip()
    if not text:
        return ""
    return f"=== HIGHEST-PRIORITY USER NOTES & CORRECTIONS ===\n{text}"


def _sanitize_assign_topics_output(
    parsed: dict[str, Any],
    allowed_topic_ids: set[str],
) -> dict[str, Any]:
    raw_assignments = parsed.get("assignments")
    assignments: list[dict[str, Any]] = []
    seen: set[str] = set()
    if isinstance(raw_assignments, list):
        for item in raw_assignments:
            if not isinstance(item, dict):
                continue
            tid = str(item.get("topic_id") or "").strip()
            if tid not in allowed_topic_ids or tid in seen:
                continue
            seen.add(tid)
            role = str(item.get("role") or "").strip()[:80]
            raw_conf = item.get("confidence", 0.7)
            if isinstance(raw_conf, bool):
                conf = 0.7
            else:
                try:
                    conf = float(raw_conf)
                except (TypeError, ValueError):
                    conf = 0.7
                if not math.isfinite(conf):
                    conf = 0.7
            conf = round(max(0.0, min(1.0, conf)), 3)
            assignments.append({"topic_id": tid, "role": role, "confidence": conf})
            if len(assignments) >= 3:
                break
    return {
        "assignments": assignments,
        "new_topic_candidate": bool(parsed.get("new_topic_candidate")),
        "reason": str(parsed.get("reason") or "").strip()[:200],
    }


def _build_thread_user_prompt(req: dict[str, Any]) -> str:
    chat_name = str(req.get("chat_name") or req.get("chat_jid") or "")
    chat_type = str(req.get("chat_type") or "dm")
    tz_label = str(req.get("timezone") or "local")
    window_key = str(req.get("window_key") or "")
    profile = req.get("chat_profile")
    topics = req.get("topics") or []
    transcript = str(req.get("transcript") or "").strip()

    parts = [
        f"Chat name: {chat_name}",
        f"Chat type: {chat_type}",
        f"Timezone: {tz_label}",
    ]
    if window_key:
        parts.append(f"Window: {window_key}")
    if isinstance(profile, dict):
        parts.append("Stage 1 chat profile:")
        parts.append(
            json.dumps(
                {
                    "category": profile.get("category"),
                    "relevance": profile.get("relevance"),
                    "summary": profile.get("summary"),
                    "entities": profile.get("entities") or [],
                },
                ensure_ascii=False,
            )
        )
    if isinstance(topics, list) and topics:
        clean_topics = [
            {
                "topic_id": t.get("topic_id"),
                "name": t.get("name"),
                "kind": t.get("kind"),
                "role": t.get("role"),
                "summary": t.get("summary"),
            }
            for t in topics
            if isinstance(t, dict)
        ]
        if clean_topics:
            parts.append("Stage 2 linked topics:")
            parts.append(json.dumps(clean_topics, ensure_ascii=False))
    parts.append("Transcript (chronological, local time, message refs [M#] annotated):")
    parts.append(transcript or "(no messages in window)")
    notes_block = _format_user_notes_block(req.get("user_notes"))
    if notes_block:
        parts.append(notes_block)
    return "\n".join(parts)


def _build_briefing_user_prompt(req: dict[str, Any]) -> str:
    window_key = str(req.get("window_key") or "")
    topic = req.get("topic") if isinstance(req.get("topic"), dict) else {}
    chats = req.get("chats") if isinstance(req.get("chats"), list) else []
    parts = [
        f"Window: {window_key}",
        f"Topic: {json.dumps(topic, ensure_ascii=False)}",
        f"Linked chats ({len(chats)}):",
    ]
    for ch in chats:
        if not isinstance(ch, dict):
            continue
        code = str(ch.get("code") or "")
        cname = str(ch.get("chat_name") or ch.get("chat_jid") or "")
        role = str(ch.get("role") or "")
        cat = str(ch.get("category") or "")
        rel = str(ch.get("relevance") or "")
        digest = str(ch.get("digest") or "").strip()
        header = f"=== [{code}] {cname}"
        meta_bits = [b for b in (f"role={role}" if role else "", f"category={cat}" if cat else "", f"relevance={rel}" if rel else "") if b]
        if meta_bits:
            header += f" ({', '.join(meta_bits)})"
        header += " ==="
        parts.append(header)
        parts.append(digest or "(no digest content)")
    notes_block = _format_user_notes_block(req.get("user_notes"))
    if notes_block:
        parts.append(notes_block)
    return "\n".join(parts)


def _build_profile_user_prompt(req: dict[str, Any]) -> str:
    chat_name = str(req.get("chat_name") or req.get("chat_jid") or "")
    chat_type = str(req.get("chat_type") or "dm")
    tz_label = str(req.get("timezone") or "local")
    stats = req.get("structural_stats") or {}
    members = req.get("member_names") or []
    transcript = str(req.get("transcript") or "").strip()
    parts = [
        f"Chat name: {chat_name}",
        f"Chat type: {chat_type}",
        f"Timezone: {tz_label}",
        f"Structural stats: {json.dumps(stats, ensure_ascii=False)}",
    ]
    if members:
        parts.append(f"Members (sample): {', '.join(str(m) for m in members[:16])}")
    parts.append("Transcript (chronological, local time, episode gaps & replies annotated):")
    parts.append(transcript or "(no text/media messages in sample)")
    notes_block = _format_user_notes_block(req.get("user_notes"))
    if notes_block:
        parts.append(notes_block)
    return "\n".join(parts)


def _build_assign_topics_user_prompt(req: dict[str, Any]) -> str:
    chat_name = str(req.get("chat_name") or req.get("chat_jid") or "")
    chat_type = str(req.get("chat_type") or "dm")
    profile = req.get("profile") if isinstance(req.get("profile"), dict) else {}
    topics = req.get("topics") if isinstance(req.get("topics"), list) else []
    compact_profile = {
        "category": profile.get("category"),
        "relevance": profile.get("relevance"),
        "summary": profile.get("summary"),
        "entities": profile.get("entities") or [],
    }
    compact_topics = [
        {
            "topic_id": str(t.get("topic_id") or "").strip(),
            "name": str(t.get("name") or "").strip(),
            "kind": str(t.get("kind") or "other").strip(),
            "summary": str(t.get("summary") or "").strip(),
        }
        for t in topics
        if isinstance(t, dict) and str(t.get("topic_id") or "").strip()
    ]
    parts = [
        f"Chat name: {chat_name}",
        f"Chat type: {chat_type}",
        f"Chat profile: {json.dumps(compact_profile, ensure_ascii=False)}",
        f"Existing topics ({len(compact_topics)}):",
        json.dumps(compact_topics, ensure_ascii=False),
    ]
    notes_block = _format_user_notes_block(req.get("user_notes"))
    if notes_block:
        parts.append(notes_block)
    return "\n".join(parts)


def _build_cluster_user_prompt(req: dict[str, Any]) -> str:
    chats = req.get("chats") or []
    edges = req.get("candidate_edges") or []
    return (
        f"Profiled non-noise chats ({len(chats)}):\n"
        f"{json.dumps(chats, ensure_ascii=False, indent=2)}\n\n"
        f"Candidate overlap edges ({len(edges)}):\n"
        f"{json.dumps(edges, ensure_ascii=False, indent=2)}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline MLX LLM JSONL adapter.")
    parser.add_argument("--engine-id", default="qwen3.6-35b-a3b-4bit")
    parser.add_argument("--model-path", required=True)
    parser.add_argument("--max-tokens", type=int, default=1200)
    args = parser.parse_args()

    loaded: tuple[Any, Any] | None = None

    def _ensure_loaded() -> tuple[Any, Any]:
        nonlocal loaded
        if loaded is not None:
            return loaded
        with contextlib.redirect_stdout(sys.stderr):
            import mlx_lm

            model, tokenizer = mlx_lm.load(args.model_path)
        loaded = (model, tokenizer)
        return loaded

    def _generate(system_prompt: str, user_prompt: str, max_tokens: int) -> str:
        model, tokenizer = _ensure_loaded()
        prompt = format_chat_prompt(tokenizer, system_prompt, user_prompt)
        with contextlib.redirect_stdout(sys.stderr):
            import mlx_lm
            from mlx_lm.sample_utils import make_sampler

            out = mlx_lm.generate(
                model,
                tokenizer,
                prompt=prompt,
                max_tokens=max_tokens,
                sampler=make_sampler(temp=0.0),
                verbose=False,
            )
        return str(out or "")

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("request must be a JSON object")
            task = str(req.get("task") or "").strip()
        except Exception as exc:
            emit({"engine": args.engine_id, "error": f"Invalid JSONL request: {exc}"})
            continue

        t0 = time.monotonic()
        if task == "profile_chat":
            chat_jid = str(req.get("chat_jid") or "").strip()
            if not chat_jid:
                emit({"task": task, "engine": args.engine_id, "error": "Missing chat_jid"})
                continue
            try:
                raw_out = _generate(
                    PROFILE_SYSTEM_PROMPT,
                    _build_profile_user_prompt(req),
                    min(args.max_tokens, 800),
                )
                parsed = extract_json_object(raw_out)
                clean = _sanitize_profile_output(parsed)
                emit(
                    {
                        "chat_jid": chat_jid,
                        "task": task,
                        "engine": args.engine_id,
                        **clean,
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            except Exception as exc:
                emit(
                    {
                        "chat_jid": chat_jid,
                        "task": task,
                        "engine": args.engine_id,
                        "error": str(exc),
                    }
                )
        elif task == "assign_topics":
            chat_jid = str(req.get("chat_jid") or "").strip()
            if not chat_jid:
                emit({"task": task, "engine": args.engine_id, "error": "Missing chat_jid"})
                continue
            raw_topics = req.get("topics")
            allowed_topic_ids = (
                {
                    str(t.get("topic_id") or "").strip()
                    for t in raw_topics
                    if isinstance(t, dict) and str(t.get("topic_id") or "").strip()
                }
                if isinstance(raw_topics, list)
                else set()
            )
            if not allowed_topic_ids:
                emit(
                    {
                        "chat_jid": chat_jid,
                        "task": task,
                        "engine": args.engine_id,
                        "assignments": [],
                        "new_topic_candidate": False,
                        "reason": "",
                        "elapsed_ms": 0,
                    }
                )
                continue
            try:
                raw_out = _generate(
                    ASSIGN_TOPICS_SYSTEM_PROMPT,
                    _build_assign_topics_user_prompt(req),
                    min(args.max_tokens, 600),
                )
                parsed = extract_json_object(raw_out)
                clean = _sanitize_assign_topics_output(parsed, allowed_topic_ids)
                emit(
                    {
                        "chat_jid": chat_jid,
                        "task": task,
                        "engine": args.engine_id,
                        **clean,
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            except Exception as exc:
                emit(
                    {
                        "chat_jid": chat_jid,
                        "task": task,
                        "engine": args.engine_id,
                        "error": str(exc),
                    }
                )
        elif task == "cluster_topics":
            raw_chats = req.get("chats")
            if not isinstance(raw_chats, list) or not raw_chats:
                emit(
                    {
                        "task": task,
                        "engine": args.engine_id,
                        "topics": [],
                        "elapsed_ms": 0,
                    }
                )
                continue
            allowed_jids = {
                str(c.get("chat_jid") or "").strip()
                for c in raw_chats
                if isinstance(c, dict) and str(c.get("chat_jid") or "").strip()
            }
            try:
                raw_out = _generate(
                    CLUSTER_SYSTEM_PROMPT,
                    _build_cluster_user_prompt(req),
                    max(args.max_tokens, 6000),
                )
                parsed = extract_json_object(raw_out)
                topics = _sanitize_topics_output(parsed, allowed_jids)
                emit(
                    {
                        "task": task,
                        "engine": args.engine_id,
                        "topics": topics,
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            except Exception as exc:
                emit(
                    {
                        "task": task,
                        "engine": args.engine_id,
                        "error": str(exc),
                    }
                )
        elif task in THREAD_TASKS:
            chat_jid = str(req.get("chat_jid") or "").strip()
            window_key = str(req.get("window_key") or "").strip()
            if not chat_jid or not window_key:
                emit(
                    {
                        "chat_jid": chat_jid,
                        "window_key": window_key,
                        "task": task,
                        "engine": args.engine_id,
                        "error": "Missing chat_jid or window_key",
                    }
                )
                continue
            raw_ref_map = req.get("ref_map")
            ref_map = (
                {str(k): str(v) for k, v in raw_ref_map.items()}
                if isinstance(raw_ref_map, dict)
                else {}
            )
            if task == "minutes":
                sys_prompt, tok_cap, sanitizer = (
                    MINUTES_SYSTEM_PROMPT,
                    max(args.max_tokens, 3200),
                    _sanitize_minutes_output,
                )
            elif task == "actions":
                sys_prompt, tok_cap, sanitizer = (
                    ACTIONS_SYSTEM_PROMPT,
                    max(args.max_tokens, 1400),
                    _sanitize_actions_output,
                )
            else:
                sys_prompt, tok_cap, sanitizer = (
                    RECEIPT_SYSTEM_PROMPT,
                    max(args.max_tokens, 1200),
                    _sanitize_receipt_output,
                )
            try:
                raw_out = _generate(sys_prompt, _build_thread_user_prompt(req), tok_cap)
                parsed = extract_json_object(raw_out)
                data_json, text = sanitizer(parsed, ref_map)
                lang = _infer_lang(text or str(req.get("transcript") or ""), str(req.get("lang_hint") or "auto"))
                emit(
                    {
                        "chat_jid": chat_jid,
                        "window_key": window_key,
                        "task": task,
                        "engine": args.engine_id,
                        "lang": lang,
                        "text": text,
                        "data_json": data_json,
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            except Exception as exc:
                emit(
                    {
                        "chat_jid": chat_jid,
                        "window_key": window_key,
                        "task": task,
                        "engine": args.engine_id,
                        "error": str(exc),
                    }
                )
        elif task == "topic_briefing":
            topic_id = str(req.get("topic_id") or "").strip()
            window_key = str(req.get("window_key") or "").strip()
            if not topic_id or not window_key:
                emit(
                    {
                        "topic_id": topic_id,
                        "window_key": window_key,
                        "task": task,
                        "engine": args.engine_id,
                        "error": "Missing topic_id or window_key",
                    }
                )
                continue
            raw_ref_map = req.get("ref_map")
            ref_map_c = (
                {
                    str(k): v
                    for k, v in raw_ref_map.items()
                    if isinstance(v, dict)
                }
                if isinstance(raw_ref_map, dict)
                else {}
            )
            try:
                raw_out = _generate(
                    TOPIC_BRIEFING_SYSTEM_PROMPT,
                    _build_briefing_user_prompt(req),
                    max(args.max_tokens, 3200),
                )
                parsed = extract_json_object(raw_out)
                data_json, text = _sanitize_topic_briefing_output(parsed, ref_map_c)
                lang = _infer_lang(text, str(req.get("lang_hint") or "auto"))
                emit(
                    {
                        "topic_id": topic_id,
                        "window_key": window_key,
                        "task": "topic_briefing",
                        "engine": args.engine_id,
                        "lang": lang,
                        "text": text,
                        "data_json": data_json,
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            except Exception as exc:
                emit(
                    {
                        "topic_id": topic_id,
                        "window_key": window_key,
                        "task": "topic_briefing",
                        "engine": args.engine_id,
                        "error": str(exc),
                    }
                )
        elif task == "contextual_qa":
            action = str(req.get("action") or "ask").strip()
            system_prompt = str(req.get("system_prompt") or "")
            user_prompt = str(req.get("user_prompt") or "")
            if not user_prompt.strip():
                emit(
                    {
                        "task": "contextual_qa",
                        "action": action,
                        "engine": args.engine_id,
                        "error": "Missing user_prompt",
                    }
                )
                continue
            try:
                raw_tok = req.get("max_tokens")
                tok_cap = (
                    max(256, min(int(raw_tok), 2400))
                    if isinstance(raw_tok, (int, float))
                    else min(max(args.max_tokens, 1200), 2000)
                )
                raw_out = _generate(system_prompt, user_prompt, tok_cap)
                parsed = extract_json_object(raw_out)
                emit(
                    {
                        "task": "contextual_qa",
                        "action": action,
                        "engine": args.engine_id,
                        "text": raw_out.strip(),
                        "data_json": parsed,
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    }
                )
            except Exception as exc:
                emit(
                    {
                        "task": "contextual_qa",
                        "action": action,
                        "engine": args.engine_id,
                        "error": str(exc),
                    }
                )
        else:
            emit(
                {
                    "task": task,
                    "engine": args.engine_id,
                    "error": f"Unsupported task: {task}",
                }
            )


if __name__ == "__main__":
    main()
