# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Zero-dependency protobuf wire decoder for WhatsApp ZWAMEDIAITEM.ZMETADATA quotes."""

from __future__ import annotations

from typing import Any


def decode_wire_fields(data: bytes) -> list[tuple[int, int, bytes | int]]:
    """Decode raw protobuf wire fields as (field_number, wire_type, value).

    Stops gracefully on truncated or non-protobuf trailing bytes.
    """
    pos = 0
    end = len(data)
    fields: list[tuple[int, int, bytes | int]] = []

    while pos < end:
        tag = 0
        shift = 0
        ok = False
        while pos < end and shift < 64:
            b = data[pos]
            pos += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                ok = True
                break
            shift += 7
        if not ok or tag == 0:
            break

        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            break

        if wire_type == 0:  # varint
            val = 0
            shift = 0
            ok = False
            while pos < end and shift < 64:
                b = data[pos]
                pos += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    ok = True
                    break
                shift += 7
            if not ok:
                break
            fields.append((field_num, wire_type, val))
        elif wire_type == 1:  # 64-bit
            if pos + 8 > end:
                break
            fields.append((field_num, wire_type, data[pos : pos + 8]))
            pos += 8
        elif wire_type == 2:  # length-delimited
            length = 0
            shift = 0
            ok = False
            while pos < end and shift < 64:
                b = data[pos]
                pos += 1
                length |= (b & 0x7F) << shift
                if not (b & 0x80):
                    ok = True
                    break
                shift += 7
            if not ok or pos + length > end:
                break
            fields.append((field_num, wire_type, data[pos : pos + length]))
            pos += length
        elif wire_type == 5:  # 32-bit
            if pos + 4 > end:
                break
            fields.append((field_num, wire_type, data[pos : pos + 4]))
            pos += 4
        else:
            break

    return fields


def _safe_utf8(raw: bytes) -> str | None:
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # Reject control-heavy binary payloads accidentally matching UTF-8.
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t\u200d\ufe0e\ufe0f")
    if printable / max(len(text), 1) < 0.85:
        return None
    return text.strip() or None


def _extract_quoted_preview(blob: bytes) -> str | None:
    """Extract a readable preview snippet from an embedded QuotedMessage protobuf."""
    sub_fields = decode_wire_fields(blob)
    if not sub_fields:
        return _safe_utf8(blob)

    # Field 1 is usually the quoted message text body.
    for fnum, wtype, val in sub_fields:
        if fnum == 1 and wtype == 2 and isinstance(val, bytes):
            txt = _safe_utf8(val)
            if txt:
                return txt

    # Fallback: scan length-delimited sub-fields (e.g., caption, filename, nested message).
    for fnum, wtype, val in sub_fields:
        if wtype != 2 or not isinstance(val, bytes) or len(val) < 2:
            continue
        txt = _safe_utf8(val)
        if txt:
            return txt
        nested = decode_wire_fields(val)
        if nested:
            for _, nw, nv in nested:
                if nw == 2 and isinstance(nv, bytes):
                    ntxt = _safe_utf8(nv)
                    if ntxt:
                        return ntxt
    return None


def extract_quote_metadata(
    metadata: bytes | None,
) -> tuple[str | None, str | None, str | None]:
    """Return (quoted_stanza_id, quoted_sender_jid, quoted_preview) from ZMETADATA."""
    if not metadata or len(metadata) < 8:
        return (None, None, None)
    # Link preview payloads are stored as binary plists, not quote protobufs.
    if metadata.startswith(b"bplist00"):
        return (None, None, None)

    quoted_stanza_id: str | None = None
    quoted_sender_jid: str | None = None
    quoted_preview: str | None = None

    for fnum, wtype, val in decode_wire_fields(metadata):
        if wtype != 2 or not isinstance(val, bytes):
            continue
        if fnum == 5 and quoted_stanza_id is None:
            candidate = _safe_utf8(val)
            if candidate and len(candidate) <= 128 and " " not in candidate:
                quoted_stanza_id = candidate
        elif fnum == 6 and quoted_sender_jid is None:
            candidate = _safe_utf8(val)
            if candidate and ("@" in candidate or candidate.replace("+", "").isdigit()):
                quoted_sender_jid = candidate
        elif fnum == 19 and quoted_preview is None:
            quoted_preview = _extract_quoted_preview(val)

    # Require at least a stanza id or sender jid to consider this a reply/quote.
    if not quoted_stanza_id and not quoted_sender_jid:
        return (None, None, None)
    return (quoted_stanza_id, quoted_sender_jid, quoted_preview)


def extract_call_metadata(metadata: bytes | None) -> dict | None:
    """Decode WhatsApp call metadata from ZWAMEDIAITEM.ZMETADATA (field 87 -> field 1).

    Returns {"is_video": bool, "missed": bool, "duration_s": int} or None.
    """
    if not metadata or metadata.startswith(b"bplist00"):
        return None
    for fnum, wtype, val in decode_wire_fields(metadata):
        if fnum != 87 or wtype != 2 or not isinstance(val, bytes):
            continue
        for sub_f, sub_w, sub_v in decode_wire_fields(val):
            if sub_f != 1 or sub_w != 2 or not isinstance(sub_v, bytes):
                continue
            is_video = 0
            outcome = 0
            duration_s = 0
            for k, kw, kv in decode_wire_fields(sub_v):
                if kw != 0 or not isinstance(kv, int):
                    continue
                if k == 1:
                    is_video = kv
                elif k == 2:
                    outcome = kv
                elif k == 3:
                    duration_s = kv
            return {
                "is_video": bool(is_video),
                "missed": bool(outcome != 0 and duration_s == 0),
                "duration_s": int(duration_s),
            }
    return None


def _decode_varint_list(field_values: list[tuple[int, bytes | int]] | list[tuple[int, int, bytes | int]]) -> list[int]:
    """Decode repeated single varints (wt == 0) and packed varints (wt == 2)."""
    out: list[int] = []
    for item in field_values:
        wt, val = item[-2], item[-1]
        if wt == 0 and isinstance(val, int):
            out.append(val)
        elif wt == 2 and isinstance(val, bytes):
            pos = 0
            end = len(val)
            while pos < end:
                num = 0
                shift = 0
                ok = False
                while pos < end and shift < 64:
                    b = val[pos]
                    pos += 1
                    num |= (b & 0x7F) << shift
                    if not (b & 0x80):
                        ok = True
                        break
                    shift += 7
                if not ok:
                    break
                out.append(num)
    return out


def _utf8_str(raw: bytes) -> str:
    try:
        return raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return ""


def extract_poll_metadata(receipt_blob: bytes | None) -> dict[str, Any] | None:
    """Decode WhatsApp poll question, options, and votes from ZWAMESSAGEINFO.ZRECEIPTINFO (field 8)."""
    if not receipt_blob or receipt_blob.startswith(b"bplist00"):
        return None

    poll_blob: bytes | None = None
    for fnum, wtype, val in decode_wire_fields(receipt_blob):
        if fnum == 8 and wtype == 2 and isinstance(val, bytes):
            poll_blob = val
            break
    if not poll_blob:
        return None

    question: str | None = None
    option_texts: list[str] = []
    selectable_count = 0
    voter_votes: dict[str, tuple[int, list[int]]] = {}
    my_indices: list[int] = []

    for fnum, wtype, val in decode_wire_fields(poll_blob):
        if fnum == 2 and wtype == 2 and isinstance(val, bytes):
            question = _safe_utf8(val) or question
        elif fnum == 3 and wtype == 2 and isinstance(val, bytes):
            opt_text: str | None = None
            for sf, sw, sv in decode_wire_fields(val):
                if sf == 1 and sw == 2 and isinstance(sv, bytes):
                    opt_text = _safe_utf8(sv)
                    if opt_text is not None:
                        break
            if opt_text is not None:
                option_texts.append(opt_text)
        elif fnum == 4 and wtype == 0 and isinstance(val, int):
            selectable_count = int(val)
        elif fnum == 5 and wtype == 2 and isinstance(val, bytes):
            sub = decode_wire_fields(val)
            voter_jid = ""
            ts_ms = 0
            f1_vals: list[tuple[int, bytes | int]] = []
            for sf, sw, sv in sub:
                if sf == 1:
                    f1_vals.append((sw, sv))
                elif sf == 4 and sw == 2 and isinstance(sv, bytes):
                    voter_jid = _utf8_str(sv)
                elif sf in (2, 5) and sw == 0 and isinstance(sv, int):
                    if sv > ts_ms:
                        ts_ms = int(sv)
            if not voter_jid:
                continue
            indices = _decode_varint_list(f1_vals) if f1_vals else [0]
            prev = voter_votes.get(voter_jid)
            if prev is None or ts_ms >= prev[0]:
                voter_votes[voter_jid] = (ts_ms, indices)
        elif fnum == 6 and wtype == 2 and isinstance(val, bytes):
            sub = decode_wire_fields(val)
            f1_vals = [(sw, sv) for sf, sw, sv in sub if sf == 1]
            has_meta = any(sf in (2, 3) for sf, _, _ in sub)
            if f1_vals:
                my_indices = _decode_varint_list(f1_vals)
            elif has_meta:
                my_indices = [0]
            else:
                my_indices = []

    if not question and not option_texts:
        return None

    voters_by_opt: list[list[str]] = [[] for _ in option_texts]
    for voter_jid, (_, indices) in voter_votes.items():
        seen_idx: set[int] = set()
        for idx in indices:
            if 0 <= idx < len(option_texts) and idx not in seen_idx:
                seen_idx.add(idx)
                voters_by_opt[idx].append(voter_jid)

    my_set = {idx for idx in my_indices if 0 <= idx < len(option_texts)}
    options = []
    total_votes = 0
    for idx, text in enumerate(option_texts):
        voters = voters_by_opt[idx]
        voted_by_me = idx in my_set
        count = len(voters) + (1 if voted_by_me else 0)
        total_votes += count
        options.append(
            {
                "text": text,
                "votes": count,
                "voted_by_me": voted_by_me,
                "voters": voters,
            }
        )

    return {
        "question": question or "",
        "selectable_count": selectable_count,
        "options": options,
        "total_votes": total_votes,
    }


def extract_reactions(receipt_blob: bytes | None) -> list[dict[str, Any]]:
    """Decode deduplicated emoji reactions from ZWAMESSAGEINFO.ZRECEIPTINFO (field 7)."""
    if not receipt_blob or receipt_blob.startswith(b"bplist00"):
        return []

    latest_by_reactor: dict[str, tuple[int, int, str, str | None, bool]] = {}
    seq = 0
    for fnum, wtype, val in decode_wire_fields(receipt_blob):
        if fnum != 7 or wtype != 2 or not isinstance(val, bytes):
            continue
        for sf, sw, sv in decode_wire_fields(val):
            if sf != 1 or sw != 2 or not isinstance(sv, bytes):
                continue
            stanza_id = ""
            sender_jid = ""
            emoji = ""
            ts_ms = 0
            flag = 0
            for rf, rw, rv in decode_wire_fields(sv):
                if rf == 1 and rw == 2 and isinstance(rv, bytes):
                    stanza_id = _utf8_str(rv)
                elif rf == 2 and rw == 2 and isinstance(rv, bytes):
                    sender_jid = _utf8_str(rv)
                elif rf == 3 and rw == 2 and isinstance(rv, bytes):
                    emoji = _utf8_str(rv)
                elif rf == 4 and rw == 0 and isinstance(rv, int):
                    ts_ms = int(rv)
                elif rf == 5 and rw == 0 and isinstance(rv, int):
                    flag = int(rv)
            from_me = (flag == 1) or (not sender_jid)
            if not sender_jid and flag == 0 and not stanza_id and not emoji and ts_ms == 0:
                continue
            key = "__me__" if from_me else sender_jid
            stored_jid = None if (from_me and not sender_jid) else (sender_jid or None)
            seq += 1
            prev = latest_by_reactor.get(key)
            if prev is None or (ts_ms, seq) >= (prev[0], prev[1]):
                latest_by_reactor[key] = (ts_ms, seq, emoji, stored_jid, from_me)

    active = [
        {
            "emoji": emoji,
            "sender_jid": stored_jid,
            "from_me": from_me,
            "ts_ms": ts_ms,
        }
        for ts_ms, _seq, emoji, stored_jid, from_me in latest_by_reactor.values()
        if emoji
    ]
    active.sort(key=lambda item: item["ts_ms"])
    return active
