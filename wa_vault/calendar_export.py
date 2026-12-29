# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Pure-stdlib RFC 5545 .ics calendar event builder and Apple Shortcuts Reminder payload helper."""

from __future__ import annotations

import hashlib
import re
from datetime import date, datetime, timedelta, timezone
from urllib.parse import quote

_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _escape_ics_text(text: str) -> str:
    """Escape text per RFC 5545 Section 3.3.11."""
    s = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    s = s.replace("\\", "\\\\")
    s = s.replace(";", "\\;")
    s = s.replace(",", "\\,")
    s = s.replace("\n", "\\n")
    return s


def _fold_ics_line(line: str) -> bytes:
    """Fold a single ICS content line at 75 UTF-8 octets without splitting multi-byte chars."""
    out = bytearray()
    cur = bytearray()
    for ch in line:
        ch_bytes = ch.encode("utf-8")
        if len(cur) + len(ch_bytes) > 75:
            out.extend(cur)
            out.extend(b"\r\n")
            cur = bytearray(b" ")
        cur.extend(ch_bytes)
    if cur:
        out.extend(cur)
    return bytes(out)


def _parse_date_or_datetime(raw: str) -> tuple[bool, date | datetime]:
    """Parse YYYY-MM-DD or ISO datetime into (is_date_only, parsed_value)."""
    s = str(raw or "").strip()
    if not s:
        raise ValueError("Missing date/time string.")
    if _DATE_ONLY_RE.match(s):
        return True, date.fromisoformat(s)
    # Accept YYYY-MM-DDTHH:MM, YYYY-MM-DD HH:MM, optional seconds, optional Z / offset.
    if len(s) == 16 and s[10] in ("T", " "):
        s = f"{s}:00"
    try:
        dt_val = datetime.fromisoformat(s)
    except ValueError as exc:
        raise ValueError(f"Unparseable date/time: {raw!r}") from exc
    return False, dt_val


def _format_ics_datetime(val: datetime) -> str:
    if val.tzinfo is not None:
        return val.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return val.strftime("%Y%m%dT%H%M%S")


def build_ics_event(
    *,
    title: str,
    start: str | None = None,
    end: str | None = None,
    all_day: bool = False,
    location: str = "",
    description: str = "",
    uid_seed: str = "",
) -> bytes:
    """Build a valid RFC 5545 VCALENDAR/VEVENT payload encoded as CRLF-delimited UTF-8 bytes."""
    clean_title = str(title or "").strip()
    if not clean_title:
        raise ValueError("Event title is required.")
    start_raw = str(start or "").strip()
    if not start_raw:
        raise ValueError("Event start date/time is required.")

    start_is_date, parsed_start = _parse_date_or_datetime(start_raw)
    treat_all_day = bool(all_day) or start_is_date

    end_raw = str(end or "").strip()
    if treat_all_day:
        start_date = (
            parsed_start if isinstance(parsed_start, date) and not isinstance(parsed_start, datetime)
            else parsed_start.date()
        )
        if end_raw:
            _, parsed_end = _parse_date_or_datetime(end_raw)
            end_date = (
                parsed_end if isinstance(parsed_end, date) and not isinstance(parsed_end, datetime)
                else parsed_end.date()
            )
            if end_date <= start_date:
                end_date = start_date + timedelta(days=1)
        else:
            end_date = start_date + timedelta(days=1)
        dtstart_line = f"DTSTART;VALUE=DATE:{start_date.strftime('%Y%m%d')}"
        dtend_line = f"DTEND;VALUE=DATE:{end_date.strftime('%Y%m%d')}"
    else:
        assert isinstance(parsed_start, datetime)
        if end_raw:
            end_is_date, parsed_end = _parse_date_or_datetime(end_raw)
            if end_is_date:
                assert isinstance(parsed_end, date)
                end_dt = datetime(
                    parsed_end.year,
                    parsed_end.month,
                    parsed_end.day,
                    parsed_start.hour,
                    parsed_start.minute,
                    parsed_start.second,
                    tzinfo=parsed_start.tzinfo,
                )
            else:
                assert isinstance(parsed_end, datetime)
                end_dt = parsed_end
                if parsed_start.tzinfo is not None and end_dt.tzinfo is None:
                    end_dt = end_dt.replace(tzinfo=parsed_start.tzinfo)
                elif parsed_start.tzinfo is None and end_dt.tzinfo is not None:
                    end_dt = end_dt.astimezone(timezone.utc).replace(tzinfo=None)
            if end_dt <= parsed_start:
                end_dt = parsed_start + timedelta(hours=1)
        else:
            end_dt = parsed_start + timedelta(hours=1)
        dtstart_line = f"DTSTART:{_format_ics_datetime(parsed_start)}"
        dtend_line = f"DTEND:{_format_ics_datetime(end_dt)}"

    seed_input = f"{uid_seed}\x00{clean_title}\x00{start_raw}".encode("utf-8")
    uid_hash = hashlib.sha256(seed_input).hexdigest()[:24]
    dtstamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//WhatsApp Vault//Contextual AI//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        "BEGIN:VEVENT",
        f"UID:{uid_hash}@whatsapp-vault.local",
        f"DTSTAMP:{dtstamp}",
        dtstart_line,
        dtend_line,
        f"SUMMARY:{_escape_ics_text(clean_title)}",
    ]
    clean_location = str(location or "").strip()
    if clean_location:
        lines.append(f"LOCATION:{_escape_ics_text(clean_location)}")
    clean_desc = str(description or "").strip()
    if clean_desc:
        lines.append(f"DESCRIPTION:{_escape_ics_text(clean_desc)}")
    lines.extend(["END:VEVENT", "END:VCALENDAR"])

    folded = [_fold_ics_line(ln) for ln in lines]
    return b"\r\n".join(folded) + b"\r\n"


def build_reminder_payload(
    *,
    title: str,
    due: str | None = None,
    notes: str = "",
    shortcut_name: str = "Add WhatsApp Reminder",
) -> dict[str, str]:
    """Build Apple Reminders text payload and URL-encoded shortcuts://run-shortcut URL."""
    clean_title = str(title or "").strip()
    if not clean_title:
        raise ValueError("Reminder title is required.")
    clean_due = str(due or "").strip()
    clean_notes = str(notes or "").strip()
    clean_shortcut = str(shortcut_name or "").strip() or "Add WhatsApp Reminder"

    text_lines = [clean_title]
    if clean_due:
        text_lines.append(f"Due: {clean_due}")
    if clean_notes:
        text_lines.append(clean_notes)
    text_payload = "\n".join(text_lines)

    shortcut_url = (
        "shortcuts://run-shortcut"
        f"?name={quote(clean_shortcut, safe='')}"
        "&input=text"
        f"&text={quote(text_payload, safe='')}"
    )
    return {
        "title": clean_title,
        "due": clean_due,
        "notes": clean_notes,
        "text": text_payload,
        "shortcut_name": clean_shortcut,
        "shortcut_url": shortcut_url,
    }
