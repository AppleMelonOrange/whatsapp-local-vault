# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Canonical identity, person-field sanitization, and mention/LID resolution (Structural SSOT)."""

from __future__ import annotations

import base64
import re
import sqlite3
from typing import Any, Iterable

_BIDI_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_NON_NAME_JID_SUFFIXES = ("@lid", "@s.whatsapp.net", "@g.us", "@broadcast", "@newsletter")
_BARE_NUMERIC_ID_RE = re.compile(r"^\d{10,16}$")

# Single-pass URL-safe tokenizer matching:
# - URLs (consumed first so embedded @digits/@lid stay untouched)
# - Group 1: literal <10-16 digits>[:device]@lid tokens (inside delimiters, JSON, or control bytes)
# - Group 2: @<8+ digits> mention tokens with valid non-email/URL/path boundary
MENTION_TOKEN_RE = re.compile(
    r'https?://[^\s<>"]+|(\d{10,16}(?::\d+)?@lid)\b|(?<![A-Za-z0-9/.\-])@(\d{8,})'
)

UNRESOLVED_LID_LABEL = "WhatsApp Member"


def strip_bidi(s: str) -> str:
    return _BIDI_RE.sub("", s).replace("\xa0", " ").strip()


def is_lid_jid(val: str | None) -> bool:
    if not val:
        return False
    return str(val).strip().lower().endswith("@lid")


def strip_device_suffix(jid: str) -> str:
    if "@" not in jid:
        return jid
    local, domain = jid.split("@", 1)
    domain_l = domain.strip().lower()
    if ":" in local and domain_l in ("lid", "s.whatsapp.net"):
        return f"{local.split(':', 1)[0].strip()}@{domain_l}"
    if domain != domain_l:
        return f"{local.strip()}@{domain_l}"
    return jid


def canonicalize_jid(jid: str | None, lid_map: dict[str, str] | None = None) -> str | None:
    """Resolve a JID (stripping :device suffix on @lid/@s.whatsapp.net) to its canonical JID."""
    if not jid:
        return None
    s = str(jid).strip()
    if not s:
        return None
    s = strip_device_suffix(s)
    if lid_map:
        return lid_map.get(s, s)
    return s


def format_phone_from_jid(jid: str | None) -> str | None:
    if not jid:
        return None
    norm = strip_device_suffix(str(jid).strip())
    if not norm.endswith("@s.whatsapp.net"):
        return None
    num = norm.split("@", 1)[0]
    if not num.isdigit():
        return None
    if num.startswith("852") and len(num) == 11:
        return f"+852 {num[3:7]} {num[7:]}"
    if num.startswith("86") and len(num) == 13:
        return f"+86 {num[2:5]} {num[5:9]} {num[9:]}"
    return f"+{num}"


def is_phone_like(val: str | None) -> bool:
    if not val:
        return True
    cleaned = strip_bidi(str(val))
    if not cleaned:
        return True
    if cleaned.lower().endswith(_NON_NAME_JID_SUFFIXES):
        return True
    stripped = re.sub(r"[\s+\-\u2010-\u2015\u2212()]", "", cleaned)
    return bool(stripped) and stripped.isdigit()


def _is_valid_protobuf_wire(blob: bytes) -> bool:
    if not blob or len(blob) < 2:
        return False
    pos = 0
    end = len(blob)
    fields = 0
    while pos < end:
        tag = 0
        shift = 0
        ok = False
        while pos < end and shift < 64:
            b = blob[pos]
            pos += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                ok = True
                break
            shift += 7
        if not ok or tag == 0:
            return False
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0 or field_num > 1000:
            return False
        if wire_type == 0:
            ok = False
            shift = 0
            while pos < end and shift < 64:
                b = blob[pos]
                pos += 1
                if not (b & 0x80):
                    ok = True
                    break
                shift += 7
            if not ok:
                return False
        elif wire_type == 1:
            if pos + 8 > end:
                return False
            pos += 8
        elif wire_type == 2:
            length = 0
            shift = 0
            ok = False
            while pos < end and shift < 64:
                b = blob[pos]
                pos += 1
                length |= (b & 0x7F) << shift
                if not (b & 0x80):
                    ok = True
                    break
                shift += 7
            if not ok or pos + length > end:
                return False
            pos += length
        elif wire_type == 5:
            if pos + 4 > end:
                return False
            pos += 4
        else:
            return False
        fields += 1
    return fields > 0 and pos == end


def is_protobuf_b64_blob(val: str) -> bool:
    """Return True if val is a raw base64-encoded protobuf blob (no spaces)."""
    if not val or " " in val or len(val) < 4:
        return False
    if not re.match(r"^[A-Za-z0-9+/=_-]{4,}$", val):
        return False
    if (
        re.match(r"^[a-z0-9]+$", val)
        or re.match(r"^[A-Z][a-z]+$", val)
        or re.match(r"^[A-Z]+$", val)
    ):
        return False
    blob: bytes | None = None
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            blob = decoder(val, validate=True)
            break
        except Exception:
            continue
    return _is_valid_protobuf_wire(blob) if blob else False


def _is_plus_encoded_member_tag(val: str) -> bool:
    """Return True if val is a '+'-prefixed base64 protobuf group member tag."""
    if not val.startswith("+") or " " in val or is_phone_like(val):
        return False
    payload = val[1:]
    if len(payload) < 4 or len(payload) % 4 != 0:
        return False
    try:
        blob = base64.b64decode(payload, validate=True)
    except Exception:
        return False
    return bool(
        blob
        and blob[0] in (0x08, 0x0A, 0x10, 0x18, 0x20)
        and _is_valid_protobuf_wire(blob)
    )


def clean_person_field(val: str | None) -> str | None:
    """Reject empty strings, raw JIDs, protobuf blobs, '+'-encoded member tags, and bare LID/phone IDs."""
    if not val:
        return None
    s = strip_bidi(str(val))
    if (
        not s
        or s.lower().endswith(_NON_NAME_JID_SUFFIXES)
        or _BARE_NUMERIC_ID_RE.match(s)
        or is_protobuf_b64_blob(s)
        or _is_plus_encoded_member_tag(s)
    ):
        return None
    return s


def format_phone_number(raw: str | None) -> str | None:
    """Return a clean formatted phone number string, or None for empty/JID/blob/non-phone values."""
    if not raw:
        return None
    s = strip_bidi(str(raw))
    if not s or is_protobuf_b64_blob(s):
        return None
    lower = s.lower()
    if lower.endswith("@s.whatsapp.net"):
        return format_phone_from_jid(s)
    if lower.endswith(_NON_NAME_JID_SUFFIXES):
        return None
    if s.isdigit():
        return format_phone_from_jid(f"{s}@s.whatsapp.net") or f"+{s}"
    stripped = re.sub(r"[\s+\-\u2010-\u2015\u2212()]", "", s)
    if stripped and stripped.isdigit():
        return s
    return None


def _as_push_label(raw: str | None) -> str | None:
    cleaned = clean_person_field(raw)
    if not cleaned:
        return None
    return cleaned if cleaned.startswith("~") else f"~{cleaned}"


def _extract_tokens(texts: list[str | None]) -> tuple[list[str], list[str]]:
    """Extract unique literal @lid tokens and @<8+digits> mention IDs in appearance order."""
    seen_lid: set[str] = set()
    lid_tokens: list[str] = []
    seen_digits: set[str] = set()
    mention_digits: list[str] = []
    for txt in texts:
        if not txt or "@" not in txt:
            continue
        for match in MENTION_TOKEN_RE.finditer(txt):
            lid_tok = match.group(1)
            digits = match.group(2)
            if lid_tok:
                if lid_tok not in seen_lid:
                    seen_lid.add(lid_tok)
                    lid_tokens.append(lid_tok)
            elif digits and digits not in seen_digits:
                seen_digits.add(digits)
                mention_digits.append(digits)
    return lid_tokens, mention_digits


def replace_tokens_plain(text: str, token_map: dict[str, str] | None) -> str:
    """Single-pass URL-safe replacement: @<digits> -> @<label>, <digits>[:dev]@lid -> <label>."""
    if not text or not token_map or "@" not in text:
        return text

    def _sub(match: re.Match[str]) -> str:
        lid_tok = match.group(1)
        if lid_tok:
            label = token_map.get(lid_tok)
            return label if label else match.group(0)
        digits = match.group(2)
        if digits:
            label = token_map.get(digits)
            return f"@{label}" if label else match.group(0)
        return match.group(0)

    return MENTION_TOKEN_RE.sub(_sub, text)


class IdentityResolver:
    """Single owner for @lid -> canonical JID and human-readable display/push/phone resolution."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        jids: Iterable[str | None] | None = None,
        chat_jids: Iterable[str | None] | None = None,
        *,
        fallback_conn: sqlite3.Connection | None = None,
    ) -> None:
        self._conn = conn
        self._fallback_conn = fallback_conn
        self._lid_map: dict[str, str] = {}
        self._contacts: dict[str, tuple[str | None, str | None, str | None]] = {}
        self._contacts_queried: set[str] = set()
        self._group_members: dict[tuple[str, str], str] = {}
        self._gm_chats_queried: set[tuple[str, str]] = set()

        # Load fallback (live overlay) mappings first so primary archive always wins.
        if fallback_conn is not None:
            self._load_lid_mappings(fallback_conn)
        self._load_lid_mappings(conn)

        init_jids = self._expand_jids(jids or ())
        if init_jids:
            self._ensure_contacts(init_jids)
        if chat_jids and init_jids:
            self._ensure_group_members(
                {str(c) for c in chat_jids if c},
                init_jids,
            )

    def _load_lid_mappings(self, target_conn: sqlite3.Connection) -> None:
        has_lid_table = (
            target_conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='lid_mappings'"
            ).fetchone()
            is not None
        )
        if has_lid_table:
            for row in target_conn.execute(
                "SELECT lid_jid, canonical_jid FROM lid_mappings "
                "WHERE lid_jid IS NOT NULL AND canonical_jid IS NOT NULL AND canonical_jid != ''"
            ).fetchall():
                lid_k = strip_device_suffix(str(row[0]).strip())
                canon_v = strip_device_suffix(str(row[1]).strip())
                if lid_k and canon_v:
                    self._lid_map[lid_k] = canon_v

    def _expand_jids(self, jids: Iterable[str | None]) -> set[str]:
        expanded: set[str] = set()
        for raw in jids:
            if not raw:
                continue
            s = strip_device_suffix(str(raw).strip())
            if not s:
                continue
            expanded.add(s)
            canon = self._lid_map.get(s)
            if canon:
                expanded.add(canon)
        return expanded

    def _ensure_contacts(self, jids: set[str]) -> None:
        missing = sorted(j for j in jids if j and j not in self._contacts_queried)
        if not missing:
            return
        self._contacts_queried.update(missing)
        for idx in range(0, len(missing), 500):
            chunk = missing[idx : idx + 500]
            ph = ",".join("?" for _ in chunk)
            if self._fallback_conn is not None:
                for cr in self._fallback_conn.execute(
                    f"SELECT jid, display_name, push_name, phone_number FROM contacts WHERE jid IN ({ph})",
                    chunk,
                ).fetchall():
                    self._contacts[str(cr[0])] = (cr[1], cr[2], cr[3])
            for cr in self._conn.execute(
                f"SELECT jid, display_name, push_name, phone_number FROM contacts WHERE jid IN ({ph})",
                chunk,
            ).fetchall():
                key = str(cr[0])
                prev = self._contacts.get(key)
                if prev is None:
                    self._contacts[key] = (cr[1], cr[2], cr[3])
                else:
                    self._contacts[key] = (
                        cr[1] if cr[1] else prev[0],
                        cr[2] if cr[2] else prev[1],
                        cr[3] if cr[3] else prev[2],
                    )

    def _ensure_group_members(self, chat_jids: set[str], member_jids: set[str]) -> None:
        if not chat_jids or not member_jids:
            return
        needed_chats: set[str] = set()
        needed_members: set[str] = set()
        for cj in chat_jids:
            for mj in member_jids:
                if (cj, mj) not in self._gm_chats_queried:
                    needed_chats.add(cj)
                    needed_members.add(mj)
        if not needed_chats or not needed_members:
            return
        for cj in needed_chats:
            for mj in needed_members:
                self._gm_chats_queried.add((cj, mj))
        sorted_chats = sorted(needed_chats)
        sorted_members = sorted(needed_members)
        for c_idx in range(0, len(sorted_chats), 200):
            c_chunk = sorted_chats[c_idx : c_idx + 200]
            c_ph = ",".join("?" for _ in c_chunk)
            for m_idx in range(0, len(sorted_members), 400):
                m_chunk = sorted_members[m_idx : m_idx + 400]
                m_ph = ",".join("?" for _ in m_chunk)
                if self._fallback_conn is not None:
                    for gr in self._fallback_conn.execute(
                        f"SELECT chat_jid, member_jid, display_name FROM group_members "
                        f"WHERE chat_jid IN ({c_ph}) AND member_jid IN ({m_ph}) "
                        f"AND display_name IS NOT NULL AND display_name != ''",
                        [*c_chunk, *m_chunk],
                    ).fetchall():
                        self._group_members[(str(gr[0]), str(gr[1]))] = str(gr[2])
                for gr in self._conn.execute(
                    f"SELECT chat_jid, member_jid, display_name FROM group_members "
                    f"WHERE chat_jid IN ({c_ph}) AND member_jid IN ({m_ph}) "
                    f"AND display_name IS NOT NULL AND display_name != ''",
                    [*c_chunk, *m_chunk],
                ).fetchall():
                    self._group_members[(str(gr[0]), str(gr[1]))] = str(gr[2])

    def canonical_jid(self, jid: str | None) -> str | None:
        return canonicalize_jid(jid, self._lid_map)

    def resolve(
        self,
        jid: str | None,
        *,
        chat_jid: str | None = None,
        group_display: str | None = None,
        fallback_name: str | None = None,
    ) -> dict[str, Any]:
        """Resolve a JID using the single canonical precedence order."""
        orig = strip_device_suffix(str(jid).strip()) if jid else None
        canon = self._lid_map.get(orig, orig) if orig else None

        c_canon = self._contacts.get(canon) if canon else None
        c_orig = self._contacts.get(orig) if (orig and orig != canon) else None

        push_name = (
            (clean_person_field(c_canon[1]) if c_canon else None)
            or (clean_person_field(c_orig[1]) if c_orig else None)
        )
        phone_number = (
            (format_phone_number(c_canon[2]) if c_canon else None)
            or (format_phone_number(c_orig[2]) if c_orig else None)
            or format_phone_from_jid(canon)
        )

        # Single precedence chain (steps 1-9):
        display_name: str | None = None
        if c_canon:
            display_name = clean_person_field(c_canon[0])
        if display_name is None and c_orig:
            display_name = clean_person_field(c_orig[0])
        if display_name is None and c_canon:
            display_name = _as_push_label(c_canon[1])
        if display_name is None and c_orig:
            display_name = _as_push_label(c_orig[1])
        if display_name is None:
            gm_raw = group_display
            if gm_raw is None and chat_jid:
                if canon:
                    gm_raw = self._group_members.get((chat_jid, canon))
                if gm_raw is None and orig and orig != canon:
                    gm_raw = self._group_members.get((chat_jid, orig))
            display_name = clean_person_field(gm_raw)
        if display_name is None:
            display_name = clean_person_field(fallback_name)
        if display_name is None:
            display_name = phone_number
        if display_name is None:
            display_name = UNRESOLVED_LID_LABEL

        return {
            "canonical_jid": canon,
            "display_name": display_name,
            "push_name": push_name,
            "phone_number": phone_number,
            "is_unresolved_lid": bool(canon and is_lid_jid(canon)),
        }

    def resolve_tokens_batch(
        self,
        items: list[tuple[str | None, list[str | None]]],
    ) -> list[dict[str, str]]:
        """Resolve literal <digits>[:dev]@lid and @<8+digits> mention tokens across a batch."""
        extracted: list[tuple[str | None, list[str], list[str]]] = []
        candidate_jids: set[str] = set()
        chat_jids: set[str] = set()
        for chat_jid, texts in items:
            lid_tokens, mention_digits = _extract_tokens(texts)
            extracted.append((chat_jid, lid_tokens, mention_digits))
            if not lid_tokens and not mention_digits:
                continue
            if chat_jid:
                chat_jids.add(chat_jid)
            for tok in lid_tokens:
                norm = strip_device_suffix(tok)
                candidate_jids.add(norm)
                canon = self._lid_map.get(norm)
                if canon:
                    candidate_jids.add(canon)
            for d in mention_digits:
                lid_jid = f"{d}@lid"
                candidate_jids.add(f"{d}@s.whatsapp.net")
                candidate_jids.add(lid_jid)
                canon = self._lid_map.get(lid_jid)
                if canon:
                    candidate_jids.add(canon)

        if not candidate_jids:
            return [{} for _ in items]

        self._ensure_contacts(candidate_jids)
        if chat_jids:
            self._ensure_group_members(chat_jids, candidate_jids)

        mention_cache: dict[tuple[str | None, str], str | None] = {}
        lid_cache: dict[tuple[str | None, str], str] = {}

        def _resolve_mention_digits(chat_jid: str | None, digits: str) -> str | None:
            key = (chat_jid, digits)
            if key in mention_cache:
                return mention_cache[key]

            lid_jid = f"{digits}@lid"
            pn_jid = f"{digits}@s.whatsapp.net"
            canon_jid = self._lid_map.get(lid_jid)
            candidates = [j for j in (canon_jid, pn_jid, lid_jid) if j]

            resolved: str | None = None
            for cj in candidates:
                c_row = self._contacts.get(cj)
                if c_row is not None:
                    resolved = clean_person_field(c_row[0]) or _as_push_label(c_row[1])
                    if resolved:
                        break
            if resolved is None and chat_jid:
                for cj in candidates:
                    resolved = clean_person_field(self._group_members.get((chat_jid, cj)))
                    if resolved:
                        break
            if resolved is None:
                for cj in candidates:
                    c_row = self._contacts.get(cj)
                    if c_row is not None:
                        resolved = format_phone_number(c_row[2])
                        if resolved:
                            break
            if resolved is None and canon_jid:
                # Only format phone for LIDs confirmed in lid_mappings (never fabricate absent IDs).
                resolved = format_phone_from_jid(canon_jid)

            mention_cache[key] = resolved
            return resolved

        results: list[dict[str, str]] = []
        for chat_jid, lid_tokens, mention_digits in extracted:
            if not lid_tokens and not mention_digits:
                results.append({})
                continue
            mapping: dict[str, str] = {}
            for tok in lid_tokens:
                lkey = (chat_jid, tok)
                if lkey not in lid_cache:
                    lid_cache[lkey] = self.resolve(tok, chat_jid=chat_jid)["display_name"]
                mapping[tok] = lid_cache[lkey]
            for d in mention_digits:
                name = _resolve_mention_digits(chat_jid, d)
                if name:
                    mapping[d] = name
            results.append(mapping)
        return results

    def resolve_tokens_in_texts(
        self,
        chat_jid: str | None,
        texts: list[str | None],
    ) -> dict[str, str]:
        return self.resolve_tokens_batch([(chat_jid, texts)])[0]
