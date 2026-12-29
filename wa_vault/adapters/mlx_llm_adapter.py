#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Offline JSONL adapter for mlx_lm (Stage 1 chat profiling & Stage 2 topic clustering)."""

from __future__ import annotations

import os

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["KMP_DUPLICATE_LIB_OK"] = "TRUE"

import argparse
import contextlib
import json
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

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL | re.IGNORECASE)
_SLUG_RE = re.compile(r"[^a-z0-9]+")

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
    '  "entities": ["0-8 concise canonical project/org/building/topic names, e.g. SMCC"],\n'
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
    "omit generic words like group, chat, hk, family, meeting, info, price, receipt."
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
    "- Prefer concise, non-overlapping topics; a chat may belong to multiple topics only when genuinely dual-purpose."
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
    entities = _sanitize_entities(parsed.get("entities"), limit=8)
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
                    max(args.max_tokens, 2400),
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
