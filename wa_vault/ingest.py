# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Multi-backup ingest/merge engine, RAM-only password session, and media extractor."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import mimetypes
import os
import plistlib
import re
import shlex
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO, Callable
from urllib.parse import quote, unquote, urlparse

from wa_vault.crypto import (
    SQLITE_MAGIC,
    KeyBag,
    WrongPasswordError,
    chmod_private,
    decrypt_stream,
    discover_local_backups,
    format_backup_timestamp,
    open_transport,
    parse_mbfile,
    read_backup_metadata,
    unwrap_file_key,
)
from wa_vault.identity import (
    canonicalize_jid,
    format_phone_from_jid,
    is_lid_jid,
    is_phone_like,
    is_protobuf_b64_blob,
    strip_bidi,
)
from wa_vault.proto import (
    decode_wire_fields,
    extract_call_metadata,
    extract_media_quality_tag,
    extract_poll_metadata,
    extract_quote_metadata,
    extract_reactions,
    extract_template_metadata,
)
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.snapshots import (
    list_reparse_snapshots,
    restore_reparse_snapshot,
    save_reparse_snapshot,
)

SYSTEM_MSG_TYPES = (6, 10)
TEMPLATE_MSG_TYPES = (19, 23, 30)
CORE_DATA_EPOCH = 978307200  # 2001-01-01 00:00:00 UTC
WA_SHARED_DOMAIN = "AppDomainGroup-group.net.whatsapp.WhatsApp.shared"
WA_SHARED_PLIST_REL = "Library/Preferences/group.net.whatsapp.WhatsApp.shared.plist"
HOME_DOMAIN = "HomeDomain"
ADDRESSBOOK_REL_PATH = "Library/AddressBook/AddressBook.sqlitedb"
LID_REL_PATH = "LID.sqlite"
EXT_CHAT_REL_PATH = "ExtChatDB/ExtChatDatabase.sqlite"
HD_COMPANION_ASSOC_TYPES = (5, 10, 19)
MOTION_COMPANION_ASSOC_TYPES = (12,)
COMPANION_ASSOC_TYPES = HD_COMPANION_ASSOC_TYPES + MOTION_COMPANION_ASSOC_TYPES
COMPANION_MEDIA_QUALITY_TAGS = (2, 4, 6, 8)
IOS_BACKUP_SOURCE_TYPES = ("local_ios_backup", "ssh_ios_backup")
LIVE_DESKTOP_SOURCE_TYPE = "live_desktop"
DEFAULT_BACKUP_REMINDER_DAYS = 14

_DEFAULT_MIME_BY_TYPE = {
    1: "image/jpeg",
    2: "video/mp4",
    3: "audio/ogg",
    8: "application/octet-stream",
    11: "video/mp4",
    15: "image/webp",
}


def _guess_mime(rel_path: str, vcard_string: str | None, msg_type: int) -> str:
    if vcard_string and "/" in vcard_string and len(vcard_string) < 100 and " " not in vcard_string:
        return vcard_string.strip().lower()
    guessed, _ = mimetypes.guess_type(rel_path)
    if guessed:
        return guessed
    ext = Path(rel_path).suffix.lower()
    if ext == ".opus":
        return "audio/ogg"
    if ext == ".webp":
        return "image/webp"
    return _DEFAULT_MIME_BY_TYPE.get(msg_type, "application/octet-stream")


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


_BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_-]{10,}$")
_strip_bidi = strip_bidi
_is_phone_like = is_phone_like
_is_protobuf_b64_blob = is_protobuf_b64_blob
_format_phone_from_jid = format_phone_from_jid
_canonicalize_jid = canonicalize_jid


def _decode_encoded_name(s: str | None) -> str | None:
    """Decode WhatsApp iOS '+' base64 protobuf member names or reject opaque tokens.

    Newer WhatsApp iOS builds store a '+'-prefixed base64 protobuf in
    ZWAGROUPMEMBER.ZFIRSTNAME where field 1 (wire type 2) holds the UTF-8
    contact name when present, or empty/varint-only metadata when absent.
    """
    if not s:
        return None
    cleaned = _strip_bidi(s)
    if not cleaned:
        return None
    if cleaned.startswith("+") and " " not in cleaned and not _is_phone_like(cleaned):
        payload = cleaned[1:]
        if len(payload) >= 4 and len(payload) % 4 == 0:
            try:
                blob = base64.b64decode(payload, validate=True)
            except Exception:
                blob = b""
            if blob and blob[0] in (0x08, 0x0A, 0x10, 0x18, 0x20):
                fields = decode_wire_fields(blob)
                if fields:
                    for fnum, wtype, val in fields:
                        if fnum == 1 and wtype == 2 and isinstance(val, bytes) and val:
                            try:
                                decoded = _strip_bidi(val.decode("utf-8"))
                            except UnicodeDecodeError:
                                decoded = ""
                            if decoded and not _is_phone_like(decoded):
                                return decoded
                    return None
    if " " not in cleaned and cleaned.endswith("=") and _BASE64_TOKEN_RE.match(cleaned):
        return None
    return cleaned


def _is_valid_pushname(s: str | None) -> bool:
    if not s:
        return False
    decoded = _decode_encoded_name(s)
    if not decoded or _is_phone_like(decoded):
        return False
    return True


def _is_encoded_member_tag(val: str | None) -> bool:
    """Return True if val is a '+'-prefixed base64/protobuf group member tag (not a phone number)."""
    if not val:
        return False
    s = _strip_bidi(str(val))
    if not s or not s.startswith("+") or " " in s:
        return False
    if re.match(r"^\+[\d\s\-()]+$", s) or _is_phone_like(s):
        return False
    decoded = _decode_encoded_name(s)
    if decoded is not None and decoded != s:
        return True
    payload = s[1:]
    if len(payload) >= 4 and len(payload) % 4 == 0:
        try:
            return bool(base64.b64decode(payload, validate=True))
        except Exception:
            return False
    return False


class AccountMismatchError(ValueError):
    """Raised when attempting to merge or seed backups from different WhatsApp accounts."""

    def __init__(
        self,
        message: str,
        *,
        vault_account_jid: str | None = None,
        backup_account_jid: str | None = None,
    ) -> None:
        super().__init__(message)
        self.vault_account_jid = vault_account_jid
        self.backup_account_jid = backup_account_jid


def _normalize_account_jid(raw: str | None) -> str | None:
    """Normalize a WhatsApp JID or phone string to `<digits>@s.whatsapp.net`."""
    if not raw:
        return None
    cleaned = _strip_bidi(str(raw))
    if not cleaned:
        return None
    if "@" in cleaned:
        user_part, domain = cleaned.split("@", 1)
        if domain.strip().lower() != "s.whatsapp.net":
            return None
        user_base = user_part.split(":", 1)[0].strip()
        if not user_base.isdigit() or len(user_base) < 6:
            return None
        return f"{user_base}@s.whatsapp.net"
    if re.search(r"[A-Za-z]", cleaned):
        return None
    digits = re.sub(r"\D", "", cleaned)
    if len(digits) < 6:
        return None
    return f"{digits}@s.whatsapp.net"


def _resolve_account_candidate(raw: Any, lid_map: dict[str, str] | None) -> str | None:
    if raw is None:
        return None
    s = _strip_bidi(str(raw))
    if not s:
        return None
    norm = _normalize_account_jid(s)
    if norm:
        return norm
    if lid_map and "@" in s:
        user_part, domain = s.split("@", 1)
        lid_key = f"{user_part.split(':', 1)[0].strip()}@{domain.strip().lower()}"
        mapped = lid_map.get(s) or lid_map.get(lid_key)
        if mapped:
            return _normalize_account_jid(mapped)
    return None


def detect_whatsapp_account(
    chat_db_path: Path,
    shared_plist_path: Path | None = None,
    lid_map: dict[str, str] | None = None,
) -> str | None:
    """Detect the owning WhatsApp account JID (`<digits>@s.whatsapp.net`) read-only."""
    if shared_plist_path is not None and shared_plist_path.exists():
        try:
            plist_data = plistlib.loads(shared_plist_path.read_bytes())
        except Exception:
            plist_data = {}
        if isinstance(plist_data, dict):
            for key in ("OwnJabberID", "LastPhoneNumber", "OwnPhoneNumber"):
                val = plist_data.get(key)
                if val is not None:
                    norm = _normalize_account_jid(str(val))
                    if norm:
                        return norm

    conn = sqlite3.connect(f"file:{chat_db_path}?mode=ro", uri=True)
    try:
        cols = _table_columns(conn, "ZWAMESSAGE")
        if "ZTOJID" in cols:
            for (raw_jid, _cnt) in conn.execute(
                "SELECT ZTOJID, COUNT(*) FROM ZWAMESSAGE "
                "WHERE ZISFROMME = 0 AND ZTOJID IS NOT NULL AND ZTOJID != '' "
                "GROUP BY ZTOJID ORDER BY 2 DESC"
            ):
                resolved = _resolve_account_candidate(raw_jid, lid_map)
                if resolved:
                    return resolved
        if "ZFROMJID" in cols:
            for (raw_jid, _cnt) in conn.execute(
                "SELECT ZFROMJID, COUNT(*) FROM ZWAMESSAGE "
                "WHERE ZISFROMME = 1 AND ZFROMJID IS NOT NULL AND ZFROMJID != '' "
                "GROUP BY ZFROMJID ORDER BY 2 DESC"
            ):
                resolved = _resolve_account_candidate(raw_jid, lid_map)
                if resolved:
                    return resolved
    finally:
        conn.close()
    return None


def get_vault_account_jid(conn: sqlite3.Connection) -> str | None:
    """Read the owning account JID from `sources` (Structural SSOT)."""
    rows = [
        str(r[0])
        for r in conn.execute(
            "SELECT DISTINCT account_jid FROM sources WHERE account_jid IS NOT NULL AND account_jid != ''"
        ).fetchall()
    ]
    if not rows:
        return None
    if len(rows) > 1:
        raise AccountMismatchError(f"Vault contains multiple conflicting account JIDs: {', '.join(rows)}")
    return rows[0]


def _clean_text(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val)
    return s if s != "" else None


def _backup_rel_path(file_id: str) -> str:
    return f"{file_id[:2]}/{file_id}"


def derive_storage_status(
    vault_only_count: int,
    overlap_count: int,
    new_on_iphone_count: int,
) -> str:
    """Derive canonical 3-bucket storage status structurally from exact counts."""
    if new_on_iphone_count > 0:
        return "needs_import"
    if overlap_count > 0:
        return "safe_to_clear"
    if vault_only_count > 0:
        return "vault_only"
    return "text_only"


def compute_backup_age_days(snapshot_or_iso: str | None, *, now: dt.datetime | None = None) -> int | None:
    """Compute whole UTC days elapsed since a backup snapshot ISO/date string."""
    if not snapshot_or_iso:
        return None
    raw = str(snapshot_or_iso).strip()
    if not raw:
        return None
    parsed: dt.datetime | None = None
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = dt.datetime.strptime(raw[:10], "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    ref = now if now is not None else dt.datetime.now(tz=dt.timezone.utc)
    delta_days = (ref - parsed).total_seconds() / 86400.0
    return max(0, int(delta_days))


def query_storage_breakdown(
    conn: sqlite3.Connection,
    *,
    reminder_days: int = DEFAULT_BACKUP_REMINDER_DAYS,
) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]], dict[str, int]]:
    """Compute 3-bucket media breakdown from messages + latest backup_file_index (Structural SSOT)."""
    latest_row = conn.execute(
        """
        SELECT source_id, label, device_name, device_udid, snapshot_date, ingested_at
        FROM sources
        ORDER BY COALESCE(snapshot_date, ingested_at) DESC, ingested_at DESC
        LIMIT 1
        """
    ).fetchone()
    latest_backup: dict[str, Any] | None = None
    latest_source_id: str | None = None
    if latest_row:
        source_count = int(conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0] or 0)
        latest_source_id = str(latest_row["source_id"])
        snap_ref = latest_row["snapshot_date"] or latest_row["ingested_at"]
        age_days = compute_backup_age_days(snap_ref)
        latest_backup = {
            "source_id": latest_source_id,
            "label": latest_row["label"],
            "device_name": latest_row["device_name"],
            "device_udid": latest_row["device_udid"],
            "snapshot_date": latest_row["snapshot_date"],
            "ingested_at": latest_row["ingested_at"],
            "source_count": source_count,
            "backup_age_days": age_days,
            "reminder_days": reminder_days,
            "backup_stale": bool(reminder_days > 0 and age_days is not None and age_days >= reminder_days),
        }

    breakdown_map: dict[str, dict[str, Any]] = {}
    totals: dict[str, int] = {
        "vault_only_count": 0,
        "vault_only_bytes": 0,
        "overlap_count": 0,
        "overlap_bytes": 0,
        "new_on_iphone_count": 0,
        "new_on_iphone_bytes": 0,
        "on_computer_count": 0,
        "on_computer_bytes": 0,
        "on_iphone_count": 0,
        "on_iphone_bytes": 0,
        "safe_to_clear_chats": 0,
        "needs_import_chats": 0,
        "vault_only_chats": 0,
        "text_only_chats": 0,
    }

    for row in conn.execute(
        """
        SELECT
            m.chat_jid,
            SUM(CASE WHEN m.media_sha256 IS NOT NULL AND bfi.relative_path IS NULL THEN 1 ELSE 0 END) AS vault_only_count,
            COALESCE(SUM(CASE WHEN m.media_sha256 IS NOT NULL AND bfi.relative_path IS NULL THEN COALESCE(m.media_size, 0) ELSE 0 END), 0) AS vault_only_bytes,
            SUM(CASE WHEN m.media_sha256 IS NOT NULL AND bfi.relative_path IS NOT NULL THEN 1 ELSE 0 END) AS overlap_count,
            COALESCE(SUM(CASE WHEN m.media_sha256 IS NOT NULL AND bfi.relative_path IS NOT NULL THEN COALESCE(m.media_size, bfi.size, 0) ELSE 0 END), 0) AS overlap_bytes,
            SUM(CASE WHEN m.media_sha256 IS NULL AND bfi.relative_path IS NOT NULL THEN 1 ELSE 0 END) AS new_on_iphone_count,
            COALESCE(SUM(CASE WHEN m.media_sha256 IS NULL AND bfi.relative_path IS NOT NULL THEN COALESCE(bfi.size, m.media_size, 0) ELSE 0 END), 0) AS new_on_iphone_bytes
        FROM messages m
        LEFT JOIN backup_file_index bfi
            ON bfi.source_id = ?
           AND bfi.domain = ?
           AND bfi.relative_path = m.media_rel_path
        WHERE m.media_rel_path IS NOT NULL
        GROUP BY m.chat_jid
        """,
        (latest_source_id, WA_SHARED_DOMAIN),
    ):
        vo_c = int(row["vault_only_count"] or 0)
        vo_b = int(row["vault_only_bytes"] or 0)
        ov_c = int(row["overlap_count"] or 0)
        ov_b = int(row["overlap_bytes"] or 0)
        nw_c = int(row["new_on_iphone_count"] or 0)
        nw_b = int(row["new_on_iphone_bytes"] or 0)
        on_comp_c = vo_c + ov_c
        on_comp_b = vo_b + ov_b
        on_iph_c = ov_c + nw_c
        on_iph_b = ov_b + nw_b
        status = derive_storage_status(vo_c, ov_c, nw_c)

        breakdown_map[str(row["chat_jid"])] = {
            "vault_only_count": vo_c,
            "vault_only_bytes": vo_b,
            "overlap_count": ov_c,
            "overlap_bytes": ov_b,
            "new_on_iphone_count": nw_c,
            "new_on_iphone_bytes": nw_b,
            "on_computer_count": on_comp_c,
            "on_computer_bytes": on_comp_b,
            "on_iphone_count": on_iph_c,
            "on_iphone_bytes": on_iph_b,
            "storage_status": status,
        }
        totals["vault_only_count"] += vo_c
        totals["vault_only_bytes"] += vo_b
        totals["overlap_count"] += ov_c
        totals["overlap_bytes"] += ov_b
        totals["new_on_iphone_count"] += nw_c
        totals["new_on_iphone_bytes"] += nw_b
        totals["on_computer_count"] += on_comp_c
        totals["on_computer_bytes"] += on_comp_b
        totals["on_iphone_count"] += on_iph_c
        totals["on_iphone_bytes"] += on_iph_b
        if status == "needs_import":
            totals["needs_import_chats"] += 1
        elif status == "safe_to_clear":
            totals["safe_to_clear_chats"] += 1
        elif status == "vault_only":
            totals["vault_only_chats"] += 1

    total_chats = int(conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0] or 0)
    totals["text_only_chats"] = max(
        0,
        total_chats
        - totals["needs_import_chats"]
        - totals["safe_to_clear_chats"]
        - totals["vault_only_chats"],
    )
    return latest_backup, breakdown_map, totals


def query_maintenance_stats(
    conn: sqlite3.Connection,
    *,
    reminder_days: int = DEFAULT_BACKUP_REMINDER_DAYS,
) -> dict[str, Any]:
    """Compute backup freshness and cross-chat media deduplication stats directly from DB (SSOT)."""
    latest_row = conn.execute(
        """
        SELECT source_id, label, device_name, device_udid, snapshot_date, ingested_at
        FROM sources
        ORDER BY COALESCE(snapshot_date, ingested_at) DESC, ingested_at DESC
        LIMIT 1
        """
    ).fetchone()
    latest_backup: dict[str, Any] | None = None
    age_days: int | None = None
    if latest_row:
        snap_ref = latest_row["snapshot_date"] or latest_row["ingested_at"]
        age_days = compute_backup_age_days(snap_ref)
        latest_backup = {
            "source_id": str(latest_row["source_id"]),
            "label": latest_row["label"],
            "device_name": latest_row["device_name"],
            "device_udid": latest_row["device_udid"],
            "snapshot_date": latest_row["snapshot_date"],
            "ingested_at": latest_row["ingested_at"],
        }
    backup_stale = bool(reminder_days > 0 and age_days is not None and age_days >= reminder_days)

    agg_row = conn.execute(
        """
        SELECT
            COUNT(*) AS total_media_refs,
            COALESCE(SUM(COALESCE(mb.size, m.media_size, 0)), 0) AS logical_bytes
        FROM messages m
        LEFT JOIN media_blobs mb ON mb.sha256 = m.media_sha256
        WHERE m.media_sha256 IS NOT NULL
        """
    ).fetchone()
    uniq_row = conn.execute(
        """
        SELECT
            COUNT(*) AS unique_blobs,
            COALESCE(SUM(COALESCE(mb.size, 0)), 0) AS physical_bytes
        FROM (SELECT DISTINCT media_sha256 FROM messages WHERE media_sha256 IS NOT NULL) u
        LEFT JOIN media_blobs mb ON mb.sha256 = u.media_sha256
        """
    ).fetchone()

    total_refs = int(agg_row["total_media_refs"] or 0)
    logical_bytes = int(agg_row["logical_bytes"] or 0)
    unique_blobs = int(uniq_row["unique_blobs"] or 0)
    physical_bytes = int(uniq_row["physical_bytes"] or 0)
    duplicate_refs = max(0, total_refs - unique_blobs)
    saved_bytes = max(0, logical_bytes - physical_bytes)

    top_duplicates = []
    for row in conn.execute(
        """
        SELECT
            m.media_sha256 AS sha256,
            mb.ext AS ext,
            COALESCE(mb.mime, MAX(m.media_mime)) AS mime,
            COALESCE(mb.size, MAX(m.media_size), 0) AS size,
            COUNT(*) AS ref_count,
            COUNT(DISTINCT m.chat_jid) AS chat_count,
            MAX(m.media_filename) AS sample_filename
        FROM messages m
        LEFT JOIN media_blobs mb ON mb.sha256 = m.media_sha256
        WHERE m.media_sha256 IS NOT NULL
        GROUP BY m.media_sha256
        HAVING COUNT(*) >= 2
        ORDER BY (COUNT(*) - 1) * COALESCE(mb.size, MAX(m.media_size), 0) DESC, COUNT(*) DESC
        LIMIT 15
        """
    ):
        size_b = int(row["size"] or 0)
        ref_c = int(row["ref_count"] or 0)
        top_duplicates.append(
            {
                "sha256": str(row["sha256"]),
                "ext": row["ext"],
                "mime": row["mime"],
                "size": size_b,
                "ref_count": ref_c,
                "chat_count": int(row["chat_count"] or 0),
                "saved_bytes": max(0, (ref_c - 1) * size_b),
                "sample_filename": row["sample_filename"],
            }
        )

    return {
        "latest_backup": latest_backup,
        "backup_age_days": age_days,
        "reminder_days": reminder_days,
        "backup_stale": backup_stale,
        "dedup": {
            "total_media_refs": total_refs,
            "unique_blobs": unique_blobs,
            "duplicate_refs": duplicate_refs,
            "logical_bytes": logical_bytes,
            "physical_bytes": physical_bytes,
            "saved_bytes": saved_bytes,
            "top_duplicates": top_duplicates,
        },
    }


def _pick_lid_columns(cols: list[str]) -> tuple[str, str] | None:
    upper_map = {c.upper(): c for c in cols}
    lid_col: str | None = None
    for cand in ("ZLID", "LID", "ZLIDJID", "LID_JID", "ZLIDUSER"):
        if cand in upper_map:
            lid_col = upper_map[cand]
            break
    if lid_col is None:
        for cu, orig in upper_map.items():
            if "LID" in cu and "VALID" not in cu:
                lid_col = orig
                break
    if lid_col is None:
        for cand in ("ZIDENTIFIER", "IDENTIFIER"):
            if cand in upper_map:
                lid_col = upper_map[cand]
                break

    pn_col: str | None = None
    for cand in ("ZPNJID", "PNJID", "ZPHONENUMBERJID", "ZWHATSAPPID", "ZUSERJID", "ZPHONENUMBER", "PHONENUMBER", "ZPN", "PN"):
        if cand in upper_map:
            pn_col = upper_map[cand]
            break
    if pn_col is None:
        for cu, orig in upper_map.items():
            if orig != lid_col and ("PNJID" in cu or "PHONE" in cu):
                pn_col = orig
                break
    if pn_col is None:
        for cand in ("ZPNUSER", "ZJID", "JID"):
            if cand in upper_map and upper_map[cand] != lid_col:
                pn_col = upper_map[cand]
                break

    if lid_col and pn_col and lid_col != pn_col:
        return lid_col, pn_col
    return None


def _load_lid_map(lid_db_path: Path) -> dict[str, str]:
    """Load bidirectional <digits>@lid <-> <digits>@s.whatsapp.net mappings read-only."""
    if not lid_db_path or not lid_db_path.exists():
        return {}
    lid_map: dict[str, str] = {}
    conn = sqlite3.connect(f"file:{lid_db_path}?mode=ro", uri=True)
    try:
        all_tables = [
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            if not str(r[0]).startswith(("sqlite_", "Z_"))
        ]
        priority = ["ZWAIDENTIFIERMAPPING", "ZWALIDACCOUNT"]
        ordered = [t for t in priority if t in all_tables] + [t for t in all_tables if t not in priority]
        for table in ordered:
            cols = [r[1] for r in conn.execute(f'PRAGMA table_info("{table}")').fetchall()]
            picked = _pick_lid_columns(cols)
            if not picked:
                continue
            lid_col, pn_col = picked
            for raw_lid, raw_pn in conn.execute(
                f'SELECT "{lid_col}", "{pn_col}" FROM "{table}" WHERE "{lid_col}" IS NOT NULL AND "{pn_col}" IS NOT NULL'
            ):
                lid_s = str(raw_lid).strip()
                pn_s = str(raw_pn).strip()
                if not lid_s or not pn_s:
                    continue
                if "@" in lid_s and not lid_s.endswith("@lid"):
                    continue
                if "@" in pn_s and not pn_s.endswith("@s.whatsapp.net"):
                    continue
                lid_digits = re.sub(r"\D", "", lid_s.split("@", 1)[0].split(":", 1)[0])
                pn_digits = re.sub(r"\D", "", pn_s.split("@", 1)[0].split(":", 1)[0])
                if not lid_digits or not pn_digits:
                    continue
                lid_jid = f"{lid_digits}@lid"
                pn_jid = f"{pn_digits}@s.whatsapp.net"
                lid_map.setdefault(lid_jid, pn_jid)
                lid_map.setdefault(pn_jid, lid_jid)
    except sqlite3.Error:
        return lid_map
    finally:
        conn.close()
    return lid_map


_LID_JID_RE = re.compile(r"^(\d+)(?::\d+)?@lid$")
_PN_JID_RE = re.compile(r"^(\d+)(?::\d+)?@s\.whatsapp\.net$")


def _extract_contactsv2_lid_map(contacts_db_path: Path) -> dict[str, str]:
    """Extract @lid -> @s.whatsapp.net mappings from ContactsV2.sqlite read-only."""
    if not contacts_db_path or not contacts_db_path.is_file():
        return {}
    out: dict[str, str] = {}
    c2 = sqlite3.connect(f"file:{contacts_db_path}?mode=ro", uri=True)
    try:
        c2_tables = {
            r[0]
            for r in c2.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "ZWAADDRESSBOOKCONTACT" not in c2_tables:
            return {}
        c2_cols = _table_columns(c2, "ZWAADDRESSBOOKCONTACT")
        if "ZLID" not in c2_cols or "ZWHATSAPPID" not in c2_cols:
            return {}
        for lid, wa_jid in c2.execute(
            "SELECT ZLID, ZWHATSAPPID FROM ZWAADDRESSBOOKCONTACT "
            "WHERE ZLID IS NOT NULL AND ZWHATSAPPID IS NOT NULL"
        ):
            lid_s = str(lid).strip()
            wa_s = str(wa_jid).strip()
            if lid_s.endswith("@lid") and wa_s.endswith("@s.whatsapp.net"):
                out.setdefault(lid_s, wa_s)
    except sqlite3.Error:
        return out
    finally:
        c2.close()
    return out


def _extract_chatstorage_lid_map(chat_conn: sqlite3.Connection) -> dict[str, str]:
    """Extract unambiguous <digits>@lid -> <digits>@s.whatsapp.net mappings from ChatStorage.sqlite."""
    tables = {
        r[0]
        for r in chat_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    lid_to_pn: dict[str, str] = {}
    ambiguous: set[str] = set()

    if "ZWACHATSESSION" in tables:
        cols = _table_columns(chat_conn, "ZWACHATSESSION")
        if "ZCONTACTJID" in cols and "ZCONTACTIDENTIFIER" in cols:
            for raw_a, raw_b in chat_conn.execute(
                "SELECT ZCONTACTJID, ZCONTACTIDENTIFIER FROM ZWACHATSESSION "
                "WHERE ZCONTACTJID IS NOT NULL AND ZCONTACTIDENTIFIER IS NOT NULL"
            ):
                a = str(raw_a).strip()
                b = str(raw_b).strip()
                m_lid_a, m_pn_b = _LID_JID_RE.match(a), _PN_JID_RE.match(b)
                m_lid_b, m_pn_a = _LID_JID_RE.match(b), _PN_JID_RE.match(a)
                if m_lid_a and m_pn_b:
                    lid_jid = f"{m_lid_a.group(1)}@lid"
                    pn_jid = f"{m_pn_b.group(1)}@s.whatsapp.net"
                elif m_lid_b and m_pn_a:
                    lid_jid = f"{m_lid_b.group(1)}@lid"
                    pn_jid = f"{m_pn_a.group(1)}@s.whatsapp.net"
                else:
                    continue
                if lid_jid in lid_to_pn and lid_to_pn[lid_jid] != pn_jid:
                    ambiguous.add(lid_jid)
                else:
                    lid_to_pn[lid_jid] = pn_jid
            for amb in ambiguous:
                lid_to_pn.pop(amb, None)

    if "ZWAPROFILEPICTUREITEM" in tables:
        pic_cols = _table_columns(chat_conn, "ZWAPROFILEPICTUREITEM")
        if "ZJID" in pic_cols and "ZPATH" in pic_cols:
            pic_map: dict[str, str] = {}
            pic_ambiguous: set[str] = set()
            for raw_jid, raw_path in chat_conn.execute(
                "SELECT ZJID, ZPATH FROM ZWAPROFILEPICTUREITEM "
                "WHERE ZJID LIKE '%@lid' AND ZPATH LIKE 'Media/Profile/%'"
            ):
                m_lid = _LID_JID_RE.match(str(raw_jid).strip())
                if not m_lid:
                    continue
                lid_digits = m_lid.group(1)
                lid_jid = f"{lid_digits}@lid"
                if lid_jid in lid_to_pn or lid_jid in ambiguous:
                    continue
                rest = str(raw_path)[len("Media/Profile/"):]
                m_pic = re.match(r"^(\d{7,15})-", rest)
                if not m_pic:
                    continue
                pn_digits = m_pic.group(1)
                if pn_digits == lid_digits:
                    continue
                pn_jid = f"{pn_digits}@s.whatsapp.net"
                if lid_jid in pic_map and pic_map[lid_jid] != pn_jid:
                    pic_ambiguous.add(lid_jid)
                else:
                    pic_map[lid_jid] = pn_jid
            for amb in pic_ambiguous:
                pic_map.pop(amb, None)
            for k, v in pic_map.items():
                lid_to_pn.setdefault(k, v)

    return lid_to_pn


def _persist_lid_mappings(vconn: sqlite3.Connection, lid_to_pn: dict[str, str]) -> int:
    """Persist discovered @lid -> @s.whatsapp.net mappings into lid_mappings."""
    rows = [
        (lid_jid, canon_jid)
        for lid_jid, canon_jid in lid_to_pn.items()
        if isinstance(lid_jid, str)
        and isinstance(canon_jid, str)
        and lid_jid.endswith("@lid")
        and canon_jid.endswith("@s.whatsapp.net")
    ]
    if not rows:
        return 0
    vconn.executemany(
        "INSERT OR REPLACE INTO lid_mappings (lid_jid, canonical_jid) VALUES (?, ?)",
        rows,
    )
    return len(rows)


def _canonicalize_extra_obj(extra_obj: dict[str, Any], lid_to_pn: dict[str, str]) -> bool:
    """Canonicalize voter and reactor JIDs inside extra_obj in-place; return True if modified."""
    changed = False
    poll = extra_obj.get("poll")
    if isinstance(poll, dict):
        poll_deduped = False
        options = poll.get("options") or []
        for opt in options:
            if not isinstance(opt, dict):
                continue
            voters = opt.get("voters")
            if isinstance(voters, list) and voters:
                new_voters: list[str] = []
                seen: set[str] = set()
                for v in voters:
                    if not v:
                        continue
                    cv = _canonicalize_jid(str(v), lid_to_pn) or str(v)
                    if cv != v:
                        changed = True
                    if cv not in seen:
                        seen.add(cv)
                        new_voters.append(cv)
                    else:
                        changed = True
                if new_voters != voters:
                    deduped = len(new_voters) != len(voters)
                    opt["voters"] = new_voters
                    changed = True
                    if deduped:
                        # Mirror proto.extract_poll_metadata: votes = len(voters) + (1 if voted_by_me else 0)
                        opt["votes"] = len(new_voters) + (1 if opt.get("voted_by_me") else 0)
                        poll_deduped = True
        if poll_deduped:
            poll["total_votes"] = sum(
                int(o.get("votes") or 0) for o in options if isinstance(o, dict)
            )
    reactions = extra_obj.get("reactions")
    if isinstance(reactions, list):
        for rx in reactions:
            if isinstance(rx, dict) and rx.get("sender_jid"):
                orig = str(rx["sender_jid"])
                canon = _canonicalize_jid(orig, lid_to_pn) or orig
                if canon != orig:
                    rx["sender_jid"] = canon
                    changed = True
    return changed


def _load_addressbook_contacts(addressbook_db_path: Path) -> dict[str, str]:
    """Load phone-digits and unique 8-digit suffixes -> full name from iOS AddressBook."""
    if not addressbook_db_path or not addressbook_db_path.exists():
        return {}
    result: dict[str, str] = {}
    suffix_names: dict[str, set[str]] = {}
    conn = sqlite3.connect(f"file:{addressbook_db_path}?mode=ro", uri=True)
    try:
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "ABPerson" not in tables or "ABMultiValue" not in tables:
            return {}
        person_cols = _table_columns(conn, "ABPerson")
        first_col = "p.First" if "First" in person_cols else "NULL"
        mid_col = "p.Middle" if "Middle" in person_cols else "NULL"
        last_col = "p.Last" if "Last" in person_cols else "NULL"
        org_col = "p.Organization" if "Organization" in person_cols else "NULL"
        nick_col = "p.Nickname" if "Nickname" in person_cols else "NULL"

        for first, middle, last, org, nick, phone_val in conn.execute(
            f"""
            SELECT {first_col}, {mid_col}, {last_col}, {org_col}, {nick_col}, mv.value
            FROM ABMultiValue mv
            JOIN ABPerson p ON p.ROWID = mv.record_id
            WHERE mv.property = 3 AND mv.value IS NOT NULL
            """
        ):
            parts = [_strip_bidi(str(x)) for x in (first, middle, last) if x and _strip_bidi(str(x))]
            full_name = " ".join(parts)
            if not full_name:
                for fallback in (org, nick):
                    if fallback and _strip_bidi(str(fallback)):
                        full_name = _strip_bidi(str(fallback))
                        break
            if not full_name or _is_phone_like(full_name):
                continue
            digits = re.sub(r"\D", "", str(phone_val))
            if len(digits) < 4:
                continue
            result.setdefault(digits, full_name)
            if len(digits) >= 8:
                suffix = digits[-8:]
                suffix_names.setdefault(suffix, set()).add(full_name)

        for suffix, names in suffix_names.items():
            if len(names) == 1 and suffix not in result:
                result[suffix] = next(iter(names))
    except sqlite3.Error:
        return result
    finally:
        conn.close()
    return result


def _lookup_addressbook_name(addressbook_contacts: dict[str, str], jid_or_phone: str | None) -> str | None:
    if not addressbook_contacts or not jid_or_phone:
        return None
    if jid_or_phone.endswith(("@g.us", "@lid")):
        return None
    raw = jid_or_phone.split("@", 1)[0] if "@" in jid_or_phone else jid_or_phone
    digits = re.sub(r"\D", "", raw)
    if not digits:
        return None
    hit = addressbook_contacts.get(digits)
    if hit:
        return hit
    if len(digits) >= 8:
        return addressbook_contacts.get(digits[-8:])
    return None


def recompute_chat_stats(
    conn: sqlite3.Connection, chat_jids: list[str] | None = None
) -> None:
    """Recompute chats summary columns directly from messages (Structural SSOT)."""
    if chat_jids is None:
        targets = [r[0] for r in conn.execute("SELECT chat_jid FROM chats").fetchall()]
    else:
        targets = list(dict.fromkeys(chat_jids))
    if not targets:
        return

    sys_ph = ",".join("?" for _ in SYSTEM_MSG_TYPES)
    for jid in targets:
        row = conn.execute(
            f"""
            SELECT
                MIN(CASE WHEN msg_type NOT IN ({sys_ph}) THEN sent_ts END) AS first_post_ts,
                MAX(CASE WHEN msg_type NOT IN ({sys_ph}) THEN sent_ts END) AS last_post_ts,
                MAX(sent_ts) AS last_event_ts,
                COUNT(*) AS message_count,
                SUM(CASE WHEN msg_type NOT IN ({sys_ph}) THEN 1 ELSE 0 END) AS post_count,
                SUM(CASE WHEN media_rel_path IS NOT NULL THEN 1 ELSE 0 END) AS media_count,
                COALESCE(SUM(CASE WHEN media_rel_path IS NOT NULL THEN COALESCE(media_size, 0) ELSE 0 END), 0) AS media_bytes,
                SUM(CASE WHEN media_sha256 IS NOT NULL THEN 1 ELSE 0 END) AS extracted_media_count,
                COALESCE(SUM(CASE WHEN media_sha256 IS NOT NULL THEN COALESCE(media_size, 0) ELSE 0 END), 0) AS extracted_media_bytes
            FROM messages
            WHERE chat_jid = ?
            """,
            (*SYSTEM_MSG_TYPES, *SYSTEM_MSG_TYPES, *SYSTEM_MSG_TYPES, jid),
        ).fetchone()
        conn.execute(
            """
            UPDATE chats SET
                first_post_ts = ?,
                last_post_ts = ?,
                last_event_ts = ?,
                message_count = ?,
                post_count = ?,
                media_count = ?,
                media_bytes = ?,
                extracted_media_count = ?,
                extracted_media_bytes = ?
            WHERE chat_jid = ?
            """,
            (
                row[0],
                row[1],
                row[2],
                row[3] or 0,
                row[4] or 0,
                row[5] or 0,
                row[6] or 0,
                row[7] or 0,
                row[8] or 0,
                jid,
            ),
        )


def _resolve_local_media_candidate(
    local_media_root: Path,
    raw_local: str,
) -> tuple[str, Path | None]:
    """Normalize a ChatStorage ZMEDIALOCALPATH into canonical Message/... form and locate on disk."""
    stripped = raw_local.lstrip("/")
    canonical_rel = stripped if stripped.startswith("Message/") else f"Message/{stripped}"
    root_resolved = local_media_root.resolve()
    for candidate_rel in (canonical_rel, stripped):
        try:
            candidate = (root_resolved / candidate_rel).resolve()
            candidate.relative_to(root_resolved)
        except (OSError, ValueError):
            continue
        if candidate.is_file():
            return canonical_rel, candidate
    return canonical_rel, None


def _vault_local_media_file(
    media_root: Path,
    vconn: sqlite3.Connection,
    source_id: str,
    src_path: Path,
    rel_path: str,
    mime: str | None,
) -> tuple[str, int]:
    """Hash and atomically copy a local media file into vault_dir/media/ (deduped by SHA-256)."""
    ext = Path(rel_path).suffix.lower() or Path(src_path).suffix.lower()
    hasher = hashlib.sha256()
    media_root.mkdir(parents=True, exist_ok=True)
    chmod_private(media_root, is_dir=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_local_", dir=str(media_root))
    tmp_path = Path(tmp_name)
    total = 0
    try:
        with os.fdopen(fd, "wb") as out_fh, open(src_path, "rb") as in_fh:
            while True:
                chunk = in_fh.read(256 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
                out_fh.write(chunk)
                total += len(chunk)
        sha = hasher.hexdigest()
        shard_dir = media_root / sha[:2]
        shard_dir.mkdir(parents=True, exist_ok=True)
        chmod_private(shard_dir, is_dir=True)
        rel_disk = f"{sha[:2]}/{sha}{ext}"
        final_path = media_root / rel_disk
        if final_path.exists():
            tmp_path.unlink(missing_ok=True)
        else:
            os.replace(tmp_path, final_path)
            chmod_private(final_path)
        actual_size = final_path.stat().st_size
        resolved_mime = mime or _guess_mime(rel_path, None, 0)
        vconn.execute(
            """
            INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(sha256) DO NOTHING
            """,
            (sha, ext, resolved_mime, actual_size, rel_disk, source_id),
        )
        return sha, actual_size
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _load_media_associations(
    ext_chat_db_path: Path | None,
) -> tuple[dict[str, str], set[str]]:
    """Read WhatsApp companion-media associations (HD/motion duplicates) from ExtChatDatabase.sqlite.

    Association types:
      - 1: album children (real visible media, MUST KEEP)
      - 5, 19: HD video companion of a parent video message
      - 10: HD photo companion of a parent photo message
      - 12: Live/Motion Photo video companion of a parent still photo
    """
    if not ext_chat_db_path or not ext_chat_db_path.is_file():
        return {}, set()
    hd_child_to_parent: dict[str, str] = {}
    companion_stanzas: set[str] = set()
    conn = sqlite3.connect(f"file:{ext_chat_db_path}?mode=ro", uri=True)
    try:
        has_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='message_parent_association'"
        ).fetchone()
        if not has_tbl:
            return {}, set()
        ph = ",".join("?" for _ in COMPANION_ASSOC_TYPES)
        for child_stz, parent_stz, assoc_type in conn.execute(
            f"SELECT stanza_id, parent_stanza_id, type FROM message_parent_association WHERE type IN ({ph})",
            COMPANION_ASSOC_TYPES,
        ):
            c_s = _clean_text(child_stz)
            p_s = _clean_text(parent_stz)
            if not c_s:
                continue
            companion_stanzas.add(c_s)
            if p_s and int(assoc_type) in HD_COMPANION_ASSOC_TYPES:
                hd_child_to_parent[c_s] = p_s
    except sqlite3.Error:
        return {}, set()
    finally:
        conn.close()
    return hd_child_to_parent, companion_stanzas


def trim_caught_up_overlay(
    vault_dir: Path,
    overlay_dir: Path | None = None,
) -> dict[str, Any]:
    """Prune overlay rows that are now completely covered by the main archive vault.

    Reads vault.sqlite strictly read-only via ATTACH (?mode=ro); writes ONLY to
    target_overlay/vault.sqlite and unlinks unreferenced overlay media blobs after commit.
    """
    from wa_vault.layered import resolve_overlay_dir

    target_overlay = resolve_overlay_dir(vault_dir, overlay_dir)
    main_db = vault_dir / "vault.sqlite"
    live_db = target_overlay / "vault.sqlite"
    if (
        not main_db.is_file()
        or not live_db.is_file()
        or main_db.resolve() == live_db.resolve()
    ):
        return {
            "ok": True,
            "pruned_messages": 0,
            "pruned_chats": 0,
            "pruned_blobs": 0,
            "freed_bytes": 0,
            "overlay_dir": str(target_overlay),
        }

    archive_uri = f"file:{quote(str(main_db.resolve()), safe='/')}?mode=ro"
    live_conn = connect_vault(target_overlay)
    pruned_blobs_rows: list[tuple[str, str, int]] = []
    pruned_messages = 0
    pruned_chats = 0
    attached = False
    try:
        live_conn.execute("ATTACH DATABASE ? AS archive", (archive_uri,))
        attached = True
        cur = live_conn.execute(
            """
            DELETE FROM messages
            WHERE EXISTS (
                SELECT 1 FROM archive.messages a
                WHERE a.chat_jid = messages.chat_jid
                  AND a.stanza_id = messages.stanza_id
                  AND (messages.media_sha256 IS NULL OR a.media_sha256 IS NOT NULL)
            )
            """
        )
        pruned_messages = int(cur.rowcount or 0)
        cur_c = live_conn.execute(
            """
            DELETE FROM chats
            WHERE NOT EXISTS (
                SELECT 1 FROM messages m WHERE m.chat_jid = chats.chat_jid
            )
            """
        )
        pruned_chats = int(cur_c.rowcount or 0)
        recompute_chat_stats(live_conn)
        pruned_blobs_rows = [
            (str(r[0]), str(r[1]), int(r[2] or 0))
            for r in live_conn.execute(
                """
                SELECT sha256, rel_disk_path, size
                FROM media_blobs
                WHERE sha256 NOT IN (
                    SELECT media_sha256 FROM messages WHERE media_sha256 IS NOT NULL
                    UNION
                    SELECT avatar_sha256 FROM chats WHERE avatar_sha256 IS NOT NULL
                    UNION
                    SELECT avatar_sha256 FROM contacts WHERE avatar_sha256 IS NOT NULL
                )
                """
            ).fetchall()
        ]
        if pruned_blobs_rows:
            live_conn.executemany(
                "DELETE FROM media_blobs WHERE sha256 = ?",
                [(r[0],) for r in pruned_blobs_rows],
            )
        live_conn.commit()
        live_conn.execute("DETACH DATABASE archive")
        attached = False
    finally:
        if attached:
            try:
                live_conn.rollback()
                live_conn.execute("DETACH DATABASE archive")
            except sqlite3.Error:
                pass
        live_conn.close()

    freed_bytes = 0
    media_root = (target_overlay / "media").resolve()
    for _sha, rel_disk_path, _sz in pruned_blobs_rows:
        if not rel_disk_path:
            continue
        try:
            candidate = (media_root / rel_disk_path).resolve()
            candidate.relative_to(media_root)
        except (OSError, ValueError):
            continue
        if candidate.is_file():
            try:
                st_size = candidate.stat().st_size
                candidate.unlink()
                freed_bytes += int(st_size)
            except OSError:
                continue
            parent = candidate.parent
            while parent != media_root:
                try:
                    parent.rmdir()
                except OSError:
                    break
                parent = parent.parent

    return {
        "ok": True,
        "pruned_messages": pruned_messages,
        "pruned_chats": pruned_chats,
        "pruned_blobs": len(pruned_blobs_rows),
        "freed_bytes": freed_bytes,
        "overlay_dir": str(target_overlay),
    }


def ingest_from_decrypted_files(
    vault_dir: Path,
    source_id: str,
    label: str,
    source_uri: str,
    chat_db_path: Path,
    manifest_db_path: Path | None = None,
    manifest_plist_path: Path | None = None,
    contacts_db_path: Path | None = None,
    addressbook_db_path: Path | None = None,
    lid_db_path: Path | None = None,
    device_name: str | None = None,
    device_udid: str | None = None,
    snapshot_date: str | None = None,
    earliest_n: int | None = None,
    account_phone: str | None = None,
    shared_plist_path: Path | None = None,
    *,
    source_type: str | None = None,
    local_media_root: Path | None = None,
    ext_chat_db_path: Path | None = None,
    archive_vault_dir: Path | None = None,
    overlay_dir: Path | None = None,
) -> dict[str, Any]:
    """Ingest chats/messages/contacts/manifest rows read-only into vault.sqlite.

    Supports idempotent multi-backup merging via UNIQUE(chat_jid, stanza_id),
    as well as manifest-less live macOS WhatsApp Desktop snapshots.
    Never deletes existing messages or modifies the input databases.
    """
    init_vault_db(vault_dir)

    manifest_plist_bytes: bytes | None = None
    is_encrypted = 0
    if manifest_plist_path is not None:
        manifest_plist_bytes = manifest_plist_path.read_bytes()
        m_plist = plistlib.loads(manifest_plist_bytes)
        is_encrypted = 1 if m_plist.get("IsEncrypted") else 0
    if source_type is None:
        if manifest_plist_path is None:
            source_type = LIVE_DESKTOP_SOURCE_TYPE
        else:
            source_type = "ssh_ios_backup" if source_uri.startswith("ssh://") else "local_ios_backup"
    is_ios_backup = source_type in IOS_BACKUP_SOURCE_TYPES and manifest_db_path is not None

    lid_map = _load_lid_map(lid_db_path) if lid_db_path else {}
    detected_account = detect_whatsapp_account(
        chat_db_path,
        shared_plist_path=shared_plist_path,
        lid_map=lid_map,
    )
    override_jid = _normalize_account_jid(account_phone) if account_phone else None
    if account_phone and detected_account is not None and override_jid != detected_account:
        raise AccountMismatchError(
            f"Provided account phone ({_format_phone_from_jid(override_jid) or account_phone}) "
            f"does not match detected WhatsApp account ({_format_phone_from_jid(detected_account) or detected_account}).",
            backup_account_jid=detected_account,
        )
    incoming_account = detected_account or override_jid
    addressbook_contacts = _load_addressbook_contacts(addressbook_db_path) if addressbook_db_path else {}
    hd_child_to_parent, companion_stanzas = _load_media_associations(ext_chat_db_path)

    # Load manifest index for WhatsApp.shared and AddressBook strictly read-only when present.
    manifest_map: dict[str, tuple[str, int, bytes]] = {}
    addressbook_manifest_entry: tuple[str, int, bytes] | None = None
    if manifest_db_path is not None:
        mconn = sqlite3.connect(f"file:{manifest_db_path}?mode=ro", uri=True)
        try:
            for file_id, rel_path, blob in mconn.execute(
                "SELECT fileID, relativePath, file FROM Files "
                "WHERE domain = ? AND flags = 1",
                (WA_SHARED_DOMAIN,),
            ):
                size = parse_mbfile(blob)["size"]
                manifest_map[rel_path] = (file_id, size, blob)
            ab_row = mconn.execute(
                "SELECT fileID, file FROM Files "
                "WHERE domain = ? AND relativePath = ? AND flags = 1 LIMIT 1",
                (HOME_DOMAIN, ADDRESSBOOK_REL_PATH),
            ).fetchone()
            if ab_row:
                ab_fid, ab_blob = ab_row
                addressbook_manifest_entry = (ab_fid, parse_mbfile(ab_blob)["size"], ab_blob)
        finally:
            mconn.close()

    cconn = sqlite3.connect(f"file:{chat_db_path}?mode=ro", uri=True)
    cconn.row_factory = sqlite3.Row
    try:
        session_cols = _table_columns(cconn, "ZWACHATSESSION")
        msg_cols = _table_columns(cconn, "ZWAMESSAGE")
        media_cols = _table_columns(cconn, "ZWAMEDIAITEM")

        # Unified canonical lid -> pn map: ChatStorage.sqlite + LID.sqlite (LID.sqlite takes priority).
        cs_lid_to_pn = _extract_chatstorage_lid_map(cconn)
        lid_to_pn: dict[str, str] = dict(cs_lid_to_pn)
        for k, v in lid_map.items():
            if k.endswith("@lid") and v.endswith("@s.whatsapp.net"):
                lid_to_pn[k] = v
        for lid_k, pn_v in cs_lid_to_pn.items():
            lid_map.setdefault(lid_k, pn_v)
            lid_map.setdefault(pn_v, lid_k)

        # Select target chats (earliest_n by first human post if requested).
        sys_ph = ",".join("?" for _ in SYSTEM_MSG_TYPES)
        if earliest_n is not None:
            target_sessions = cconn.execute(
                f"""
                SELECT c.Z_PK, c.ZCONTACTJID,
                       {"c.ZPARTNERNAME" if "ZPARTNERNAME" in session_cols else "NULL"} AS partner_name
                FROM ZWACHATSESSION c
                JOIN ZWAMESSAGE m ON m.ZCHATSESSION = c.Z_PK
                WHERE m.ZMESSAGETYPE NOT IN ({sys_ph})
                  AND c.ZCONTACTJID IS NOT NULL AND c.ZCONTACTJID != ''
                GROUP BY c.Z_PK
                ORDER BY MIN(m.ZMESSAGEDATE) ASC
                LIMIT ?
                """,
                (*SYSTEM_MSG_TYPES, earliest_n),
            ).fetchall()
        else:
            target_sessions = cconn.execute(
                f"""
                SELECT Z_PK, ZCONTACTJID,
                       {"ZPARTNERNAME" if "ZPARTNERNAME" in session_cols else "NULL"} AS partner_name
                FROM ZWACHATSESSION
                WHERE ZCONTACTJID IS NOT NULL AND ZCONTACTJID != ''
                ORDER BY Z_PK ASC
                """
            ).fetchall()

        target_pks = [int(r["Z_PK"]) for r in target_sessions]
        pk_to_jid = {int(r["Z_PK"]): str(r["ZCONTACTJID"]) for r in target_sessions}

        # Build contact name/about/avatar map from all available read-only sources.
        contacts: dict[str, dict[str, str | None]] = {}

        def _pick_avatar_rel(raw_path: str | None) -> str | None:
            if not raw_path or not raw_path.startswith("Media/Profile/"):
                return None
            for cand in (raw_path + ".jpg", raw_path + ".thumb", raw_path):
                if cand in manifest_map:
                    return cand
            return None

        def _linked_phone_jid(jid: str | None) -> str | None:
            if not jid:
                return None
            if jid.endswith("@s.whatsapp.net"):
                return jid
            peer = lid_map.get(jid)
            if peer and peer.endswith("@s.whatsapp.net"):
                return peer
            return None

        def touch_contact(
            jid: str | None,
            display_name: str | None = None,
            push_name: str | None = None,
            phone: str | None = None,
            about_text: str | None = None,
            avatar_rel_path: str | None = None,
        ) -> None:
            jid = _canonicalize_jid(jid, lid_to_pn)
            if not jid:
                return
            phone_jid = _linked_phone_jid(jid)
            entry = contacts.setdefault(
                jid,
                {
                    "display_name": None,
                    "push_name": None,
                    "phone_number": _format_phone_from_jid(phone_jid or jid),
                    "about_text": None,
                    "avatar_rel_path": None,
                },
            )
            if display_name:
                cleaned = _decode_encoded_name(display_name)
                if cleaned and not _is_phone_like(cleaned) and not entry["display_name"]:
                    entry["display_name"] = cleaned
            if push_name:
                cleaned_pn = _decode_encoded_name(push_name)
                if cleaned_pn and not _is_phone_like(cleaned_pn) and not entry["push_name"]:
                    entry["push_name"] = cleaned_pn
            if phone and not entry["phone_number"]:
                cleaned_ph = _strip_bidi(phone)
                if cleaned_ph:
                    entry["phone_number"] = cleaned_ph
            if about_text and not entry["about_text"]:
                ab = about_text.strip()
                if ab:
                    entry["about_text"] = ab
            if avatar_rel_path and not entry["avatar_rel_path"]:
                entry["avatar_rel_path"] = avatar_rel_path
            if not entry["display_name"] and phone_jid:
                ab_name = _lookup_addressbook_name(addressbook_contacts, phone_jid)
                if ab_name:
                    entry["display_name"] = ab_name
            if not entry["phone_number"] and phone_jid:
                entry["phone_number"] = _format_phone_from_jid(phone_jid)

        if contacts_db_path and contacts_db_path.exists():
            c2 = sqlite3.connect(f"file:{contacts_db_path}?mode=ro", uri=True)
            try:
                c2_cols = _table_columns(c2, "ZWAADDRESSBOOKCONTACT")
                if "ZWHATSAPPID" in c2_cols:
                    full_expr = "ZFULLNAME" if "ZFULLNAME" in c2_cols else "NULL"
                    lid_expr = "ZLID" if "ZLID" in c2_cols else "NULL"
                    phone_expr = "ZPHONENUMBER" if "ZPHONENUMBER" in c2_cols else "NULL"
                    about_expr = "ZABOUTTEXT" if "ZABOUTTEXT" in c2_cols else "NULL"
                    for full, wa_jid, lid, phone, about in c2.execute(
                        f"SELECT {full_expr}, ZWHATSAPPID, {lid_expr}, {phone_expr}, {about_expr} "
                        "FROM ZWAADDRESSBOOKCONTACT"
                    ):
                        if wa_jid and lid:
                            wa_s, lid_s = str(wa_jid), str(lid)
                            if lid_s.endswith("@lid") and wa_s.endswith("@s.whatsapp.net"):
                                lid_map.setdefault(lid_s, wa_s)
                                lid_map.setdefault(wa_s, lid_s)
                                lid_to_pn.setdefault(lid_s, wa_s)
                        if wa_jid:
                            touch_contact(str(wa_jid), display_name=full, phone=phone, about_text=about)
                        if lid:
                            touch_contact(str(lid), display_name=full, phone=phone, about_text=about)
            finally:
                c2.close()

        tables = {
            r[0]
            for r in cconn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "ZWAPROFILEPUSHNAME" in tables:
            for jid, pname in cconn.execute("SELECT ZJID, ZPUSHNAME FROM ZWAPROFILEPUSHNAME"):
                touch_contact(jid, push_name=pname)
        if "ZWAGROUPMEMBER" in tables:
            gm_cols = _table_columns(cconn, "ZWAGROUPMEMBER")
            name_expr = "ZCONTACTNAME" if "ZCONTACTNAME" in gm_cols else "NULL"
            for mjid, cname in cconn.execute(
                f"SELECT ZMEMBERJID, {name_expr} FROM ZWAGROUPMEMBER"
            ):
                if cname and not _is_encoded_member_tag(cname):
                    touch_contact(mjid, display_name=cname)
                else:
                    touch_contact(mjid)
        if "ZWAPROFILEPICTUREITEM" in tables:
            for pjid, ppath in cconn.execute(
                "SELECT ZJID, ZPATH FROM ZWAPROFILEPICTUREITEM "
                "WHERE ZJID NOT LIKE 'om_%' AND ZPATH LIKE 'Media/Profile/%'"
            ):
                av_rel = _pick_avatar_rel(ppath)
                if av_rel:
                    touch_contact(str(pjid), avatar_rel_path=av_rel)
        for s in target_sessions:
            jid = str(s["ZCONTACTJID"])
            if not jid.endswith("@g.us"):
                touch_contact(jid, display_name=_clean_text(s["partner_name"]))

        # Propagate names/phones/avatars across linked @lid <-> @s.whatsapp.net pairs.
        for jid in list(contacts.keys()):
            peer = lid_map.get(jid)
            if peer and peer in contacts:
                src_c = contacts[peer]
                dst_c = contacts[jid]
                for field in ("display_name", "push_name", "phone_number", "about_text", "avatar_rel_path"):
                    if not dst_c[field] and src_c[field]:
                        dst_c[field] = src_c[field]
            phone_jid = _linked_phone_jid(jid)
            if phone_jid and not contacts[jid]["display_name"]:
                ab_name = _lookup_addressbook_name(addressbook_contacts, phone_jid)
                if ab_name:
                    contacts[jid]["display_name"] = ab_name
            if phone_jid and not contacts[jid]["phone_number"]:
                contacts[jid]["phone_number"] = _format_phone_from_jid(phone_jid)

        def resolve_name(jid: str | None, fallback_push: str | None = None) -> str | None:
            if not jid:
                decoded_fb = _decode_encoded_name(fallback_push)
                return decoded_fb if (decoded_fb and not _is_phone_like(decoded_fb)) else None
            c = contacts.get(jid)
            if c:
                if c["display_name"]:
                    return c["display_name"]
                if c["push_name"]:
                    return c["push_name"]
            peer = lid_map.get(jid)
            if peer:
                pc = contacts.get(peer)
                if pc:
                    if pc["display_name"]:
                        return pc["display_name"]
                    if pc["push_name"]:
                        return pc["push_name"]
            phone_jid = _linked_phone_jid(jid)
            if phone_jid:
                ab_name = _lookup_addressbook_name(addressbook_contacts, phone_jid)
                if ab_name:
                    return ab_name
            if _is_valid_pushname(fallback_push):
                return _strip_bidi(str(fallback_push))
            formatted = format_phone_from_jid(phone_jid or jid)
            if formatted:
                return formatted
            if is_lid_jid(jid):
                return "WhatsApp Member"
            return jid

        # Group metadata (created_ts, creator, owner, group picture) for target chats.
        group_info_map: dict[str, dict[str, Any]] = {}
        if target_pks and "ZWAGROUPINFO" in tables:
            gi_cols = _table_columns(cconn, "ZWAGROUPINFO")
            ph = ",".join("?" for _ in target_pks)
            cdate_expr = "ZCREATIONDATE" if "ZCREATIONDATE" in gi_cols else "NULL"
            creator_expr = "ZCREATORJID" if "ZCREATORJID" in gi_cols else "NULL"
            owner_expr = "ZOWNERJID" if "ZOWNERJID" in gi_cols else "NULL"
            pic_expr = "ZPICTUREPATH" if "ZPICTUREPATH" in gi_cols else "NULL"
            for chat_pk, cdate, creator, owner, pic in cconn.execute(
                f"SELECT ZCHATSESSION, {cdate_expr}, {creator_expr}, {owner_expr}, {pic_expr} "
                f"FROM ZWAGROUPINFO WHERE ZCHATSESSION IN ({ph})",
                target_pks,
            ):
                jid = pk_to_jid.get(int(chat_pk))
                if not jid:
                    continue
                av_rel = _pick_avatar_rel(pic)
                group_info_map[jid] = {
                    "created_ts": (CORE_DATA_EPOCH + float(cdate)) if cdate is not None else None,
                    "creator_jid": _canonicalize_jid(_clean_text(creator), lid_to_pn),
                    "owner_jid": _canonicalize_jid(_clean_text(owner), lid_to_pn),
                    "avatar_rel_path": av_rel,
                }

        # Group member rosters for target chats, aggregated by (chat_jid, canonical member_jid).
        group_member_rows: list[tuple] = []
        if target_pks and "ZWAGROUPMEMBER" in tables:
            gm_cols = _table_columns(cconn, "ZWAGROUPMEMBER")
            if "ZCHATSESSION" in gm_cols:
                ph = ",".join("?" for _ in target_pks)
                name_expr = "ZCONTACTNAME" if "ZCONTACTNAME" in gm_cols else "NULL"
                first_expr = "ZFIRSTNAME" if "ZFIRSTNAME" in gm_cols else "NULL"
                admin_expr = "ZISADMIN" if "ZISADMIN" in gm_cols else "0"
                active_expr = "ZISACTIVE" if "ZISACTIVE" in gm_cols else "1"
                gm_agg: dict[tuple[str, str], dict[str, Any]] = {}
                for chat_pk, mjid, cname, fname, is_admin, is_active in cconn.execute(
                    f"SELECT ZCHATSESSION, ZMEMBERJID, {name_expr}, {first_expr}, {admin_expr}, {active_expr} "
                    f"FROM ZWAGROUPMEMBER WHERE ZCHATSESSION IN ({ph}) AND ZMEMBERJID IS NOT NULL",
                    target_pks,
                ):
                    chat_jid = pk_to_jid.get(int(chat_pk))
                    if not chat_jid:
                        continue
                    mjid_s = _canonicalize_jid(str(mjid), lid_to_pn)
                    if not mjid_s:
                        continue
                    if cname and not _is_encoded_member_tag(cname):
                        touch_contact(mjid_s, display_name=cname)
                    else:
                        touch_contact(mjid_s)
                    member_tag = (
                        _decode_encoded_name(fname)
                        if _is_encoded_member_tag(fname)
                        else (_decode_encoded_name(cname) if _is_encoded_member_tag(cname) else None)
                    )
                    resolved_member = (contacts.get(mjid_s) or {}).get("display_name")
                    if resolved_member and resolved_member.endswith(("@lid", "@s.whatsapp.net")):
                        resolved_member = None
                    active_flag = 1 if is_active else 0
                    admin_flag = 1 if is_admin else 0
                    key = (chat_jid, mjid_s)
                    slot = gm_agg.get(key)
                    if slot is None:
                        gm_agg[key] = {
                            "display_name": resolved_member,
                            "active_tag": member_tag if active_flag else None,
                            "fallback_tag": member_tag,
                            "is_admin": admin_flag,
                            "is_active": active_flag,
                        }
                    else:
                        slot["is_admin"] = max(slot["is_admin"], admin_flag)
                        slot["is_active"] = max(slot["is_active"], active_flag)
                        if not slot["display_name"] and resolved_member:
                            slot["display_name"] = resolved_member
                        if active_flag and member_tag:
                            slot["active_tag"] = member_tag
                        elif not slot["fallback_tag"] and member_tag:
                            slot["fallback_tag"] = member_tag
                for (chat_jid, mjid_s), slot in gm_agg.items():
                    group_member_rows.append(
                        (
                            chat_jid,
                            mjid_s,
                            slot["display_name"],
                            slot["active_tag"] or slot["fallback_tag"],
                            slot["is_admin"],
                            slot["is_active"],
                        )
                    )

        # Link card metadata per message PK (only for target chats).
        link_cards: dict[int, tuple[str | None, str | None]] = {}
        if target_pks and "ZWAMESSAGEDATAITEM" in tables:
            ph = ",".join("?" for _ in target_pks)
            for msg_pk, title, summary in cconn.execute(
                f"""
                SELECT di.ZMESSAGE, di.ZTITLE, di.ZSUMMARY
                FROM ZWAMESSAGEDATAITEM di
                JOIN ZWAMESSAGE m ON m.Z_PK = di.ZMESSAGE
                WHERE m.ZCHATSESSION IN ({ph})
                  AND (di.ZTITLE IS NOT NULL OR di.ZSUMMARY IS NOT NULL)
                """,
                target_pks,
            ):
                if msg_pk not in link_cards:
                    link_cards[int(msg_pk)] = (_clean_text(title), _clean_text(summary))

        # Write to vault.sqlite.
        vconn = connect_vault(vault_dir)
        archive_conn: sqlite3.Connection | None = None
        if (
            not is_ios_backup
            and archive_vault_dir is not None
            and archive_vault_dir.resolve() != vault_dir.resolve()
            and (archive_vault_dir / "vault.sqlite").is_file()
        ):
            archive_conn = connect_vault(archive_vault_dir, readonly=True)
        now_iso = dt.datetime.now(tz=dt.timezone.utc).isoformat()
        referenced_files: dict[str, tuple[str, int, bytes]] = {}
        local_media_files: dict[str, tuple[Path, str | None]] = {}
        local_avatar_files: dict[str, Path] = {}
        msg_count = 0
        skipped_archived = 0
        quote_count = 0
        media_vaulted = 0
        media_vaulted_bytes = 0
        cur_arch_chat_jid: str | None = None
        cur_arch_media: dict[str, int] = {}

        try:
            existing_account = get_vault_account_jid(vconn)
            if existing_account is not None:
                if incoming_account is None:
                    raise AccountMismatchError(
                        f"Could not identify WhatsApp account phone number for incoming backup; "
                        f"refusing to merge into vault for {_format_phone_from_jid(existing_account) or existing_account}.",
                        vault_account_jid=existing_account,
                        backup_account_jid=None,
                    )
                if incoming_account != existing_account:
                    raise AccountMismatchError(
                        f"Refusing to merge backup for WhatsApp account "
                        f"{_format_phone_from_jid(incoming_account) or incoming_account} into vault belonging to "
                        f"{_format_phone_from_jid(existing_account) or existing_account}. "
                        "Use a separate vault directory per WhatsApp account.",
                        vault_account_jid=existing_account,
                        backup_account_jid=incoming_account,
                    )

            norm_uri = _normalize_watch_uri(source_uri)
            backup_fingerprint = _backup_fingerprint(device_udid, snapshot_date, norm_uri)
            vconn.execute(
                """
                INSERT INTO sources (
                    source_id, label, source_type, uri, is_encrypted,
                    device_name, device_udid, snapshot_date, backup_fingerprint,
                    account_jid, manifest_plist, ingested_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_id) DO UPDATE SET
                    label = excluded.label,
                    uri = excluded.uri,
                    is_encrypted = excluded.is_encrypted,
                    device_name = COALESCE(excluded.device_name, sources.device_name),
                    device_udid = COALESCE(excluded.device_udid, sources.device_udid),
                    snapshot_date = COALESCE(excluded.snapshot_date, sources.snapshot_date),
                    backup_fingerprint = excluded.backup_fingerprint,
                    account_jid = COALESCE(excluded.account_jid, sources.account_jid),
                    manifest_plist = excluded.manifest_plist,
                    ingested_at = excluded.ingested_at
                """,
                (
                    source_id,
                    label,
                    source_type,
                    norm_uri,
                    is_encrypted,
                    device_name,
                    device_udid,
                    snapshot_date,
                    backup_fingerprint,
                    incoming_account,
                    manifest_plist_bytes,
                    now_iso,
                ),
            )
            if is_ios_backup:
                vconn.execute(
                    """
                    INSERT INTO watch_paths (uri, label, added_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(uri) DO UPDATE SET
                        label = COALESCE(excluded.label, watch_paths.label)
                    """,
                    (norm_uri, label, now_iso),
                )
            _persist_lid_mappings(vconn, lid_to_pn)

            # Ensure any DM chat whose chat_jid is a mapped @lid keeps a synced contacts row
            # so chats.chat_jid never points to a missing contacts entry.
            for s in target_sessions:
                jid = str(s["ZCONTACTJID"])
                if not jid.endswith("@g.us"):
                    canon_jid = _canonicalize_jid(jid, lid_to_pn) or jid
                    if canon_jid != jid and canon_jid in contacts and jid not in contacts:
                        contacts[jid] = dict(contacts[canon_jid])

            # Upsert contacts (with about text & avatar path).
            vconn.executemany(
                """
                INSERT INTO contacts (jid, display_name, push_name, phone_number, about_text, avatar_rel_path)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(jid) DO UPDATE SET
                    display_name = COALESCE(excluded.display_name, contacts.display_name),
                    push_name = COALESCE(excluded.push_name, contacts.push_name),
                    phone_number = COALESCE(excluded.phone_number, contacts.phone_number),
                    about_text = COALESCE(excluded.about_text, contacts.about_text),
                    avatar_rel_path = COALESCE(excluded.avatar_rel_path, contacts.avatar_rel_path)
                """,
                [
                    (
                        j,
                        c["display_name"],
                        c["push_name"],
                        c["phone_number"],
                        c["about_text"],
                        c["avatar_rel_path"],
                    )
                    for j, c in contacts.items()
                ],
            )
            for c in contacts.values():
                av = c["avatar_rel_path"]
                if av and av in manifest_map:
                    referenced_files[av] = manifest_map[av]
                elif av and not manifest_map and local_media_root is not None:
                    _, av_disk = _resolve_local_media_candidate(local_media_root, av)
                    if av_disk is not None:
                        local_avatar_files[av] = av_disk

            # Upsert chats (resolving DM phone-only ZPARTNERNAMEs to real names + group info).
            for s in target_sessions:
                jid = str(s["ZCONTACTJID"])
                chat_type = "group" if jid.endswith("@g.us") else "dm"
                pname = _clean_text(s["partner_name"])
                if chat_type == "group":
                    display = (_strip_bidi(pname) if pname else "") or jid
                    gi = group_info_map.get(jid, {})
                    created_ts = gi.get("created_ts")
                    creator_jid = gi.get("creator_jid")
                    owner_jid = gi.get("owner_jid")
                    avatar_rel = gi.get("avatar_rel_path")
                else:
                    canon_jid = _canonicalize_jid(jid, lid_to_pn) or jid
                    if pname and not _is_phone_like(pname):
                        display = _strip_bidi(pname)
                    else:
                        resolved = resolve_name(canon_jid)
                        display = resolved if (resolved and not _is_phone_like(resolved)) else (_strip_bidi(pname) if pname else (resolved or canon_jid))
                    created_ts = None
                    creator_jid = None
                    owner_jid = None
                    avatar_rel = (contacts.get(canon_jid) or {}).get("avatar_rel_path")

                if avatar_rel and avatar_rel in manifest_map:
                    referenced_files[avatar_rel] = manifest_map[avatar_rel]
                elif avatar_rel and not manifest_map and local_media_root is not None:
                    _, av_disk = _resolve_local_media_candidate(local_media_root, avatar_rel)
                    if av_disk is not None:
                        local_avatar_files[avatar_rel] = av_disk

                vconn.execute(
                    """
                    INSERT INTO chats (chat_jid, display_name, chat_type, created_ts, creator_jid, owner_jid, avatar_rel_path)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(chat_jid) DO UPDATE SET
                        display_name = excluded.display_name,
                        created_ts = COALESCE(excluded.created_ts, chats.created_ts),
                        creator_jid = COALESCE(excluded.creator_jid, chats.creator_jid),
                        owner_jid = COALESCE(excluded.owner_jid, chats.owner_jid),
                        avatar_rel_path = COALESCE(excluded.avatar_rel_path, chats.avatar_rel_path)
                    """,
                    (jid, display, chat_type, created_ts, creator_jid, owner_jid, avatar_rel),
                )

            if group_member_rows:
                vconn.executemany(
                    """
                    INSERT INTO group_members (chat_jid, member_jid, display_name, member_tag, is_admin, is_active)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(chat_jid, member_jid) DO UPDATE SET
                        display_name = COALESCE(excluded.display_name, group_members.display_name),
                        member_tag = COALESCE(excluded.member_tag, group_members.member_tag),
                        is_admin = excluded.is_admin,
                        is_active = excluded.is_active
                    """,
                    group_member_rows,
                )

            # Stream messages for target chats.
            if target_pks:
                ph = ",".join("?" for _ in target_pks)
                meta_col = "mi.ZMETADATA" if "ZMETADATA" in media_cols else "NULL"
                title_col = "mi.ZTITLE" if "ZTITLE" in media_cols else "NULL"
                vcard_col = "mi.ZVCARDSTRING" if "ZVCARDSTRING" in media_cols else "NULL"
                vcard_name_col = "mi.ZVCARDNAME" if "ZVCARDNAME" in media_cols else "NULL"
                lat_col = "mi.ZLATITUDE" if "ZLATITUDE" in media_cols else "NULL"
                lng_col = "mi.ZLONGITUDE" if "ZLONGITUDE" in media_cols else "NULL"
                dur_col = "mi.ZMOVIEDURATION" if "ZMOVIEDURATION" in media_cols else "NULL"
                ge_col = "m.ZGROUPEVENTTYPE" if "ZGROUPEVENTTYPE" in msg_cols else "0"
                star_col = "m.ZSTARRED" if "ZSTARRED" in msg_cols else "0"
                cdc_col = (
                    "m.ZCHILDMESSAGESDELIVEREDCOUNT"
                    if "ZCHILDMESSAGESDELIVEREDCOUNT" in msg_cols
                    else "0"
                )

                # Resolve downloaded HD companion files so parent bubbles upgrade cleanly to HD
                # instead of leaving duplicate HD/SD rows (or un-downloaded HD ghost bubbles).
                hd_upgrade_by_parent: dict[str, dict[str, Any]] = {}
                if hd_child_to_parent and "ZWAMEDIAITEM" in tables and "ZMEDIALOCALPATH" in media_cols:
                    child_ids = list(hd_child_to_parent.keys())
                    for i in range(0, len(child_ids), 500):
                        chunk = child_ids[i : i + 500]
                        c_ph = ",".join("?" for _ in chunk)
                        for c_row in cconn.execute(
                            f"""
                            SELECT m.ZSTANZAID AS stanza_id,
                                   m.ZMESSAGETYPE AS msg_type,
                                   mi.ZMEDIALOCALPATH AS media_local_path,
                                   {vcard_col} AS vcard_string
                            FROM ZWAMESSAGE m
                            JOIN ZWAMEDIAITEM mi ON m.ZMEDIAITEM = mi.Z_PK
                            WHERE m.ZSTANZAID IN ({c_ph})
                              AND mi.ZMEDIALOCALPATH IS NOT NULL
                            """,
                            chunk,
                        ):
                            c_stz = _clean_text(c_row["stanza_id"])
                            raw_hd = _clean_text(c_row["media_local_path"])
                            if not c_stz or not raw_hd:
                                continue
                            parent_stz = hd_child_to_parent.get(c_stz)
                            if not parent_stz:
                                continue
                            c_mt = int(c_row["msg_type"] or 0)
                            c_vc = _clean_text(c_row["vcard_string"])
                            if manifest_map:
                                cand = raw_hd
                                hit = manifest_map.get(cand)
                                if hit is None:
                                    alt = "Message/" + raw_hd.lstrip("/")
                                    hit = manifest_map.get(alt)
                                    if hit is not None:
                                        cand = alt
                                if hit is not None:
                                    hd_upgrade_by_parent[parent_stz] = {
                                        "rel_path": cand,
                                        "size": hit[1],
                                        "mime": _guess_mime(cand, c_vc, c_mt),
                                        "manifest_hit": hit,
                                        "disk_path": None,
                                    }
                            elif local_media_root is not None:
                                canonical_rel, disk_path = _resolve_local_media_candidate(
                                    local_media_root, raw_hd
                                )
                                if disk_path is not None:
                                    try:
                                        hd_sz = disk_path.stat().st_size
                                    except OSError:
                                        continue
                                    hd_upgrade_by_parent[parent_stz] = {
                                        "rel_path": canonical_rel,
                                        "size": hd_sz,
                                        "mime": _guess_mime(canonical_rel, c_vc, c_mt),
                                        "manifest_hit": None,
                                        "disk_path": disk_path,
                                    }

                skipped_companion_stanzas: set[str] = set(companion_stanzas)
                hd_parent_upgrades: list[tuple[str, str, str, int | None, str | None]] = []
                gm_join = (
                    "LEFT JOIN ZWAGROUPMEMBER gm ON m.ZGROUPMEMBER = gm.Z_PK"
                    if "ZGROUPMEMBER" in msg_cols and "ZWAGROUPMEMBER" in tables
                    else ""
                )
                gm_jid_col = "gm.ZMEMBERJID" if gm_join else "NULL"
                has_receipt_info = (
                    "ZWAMESSAGEINFO" in tables
                    and "ZMESSAGEINFO" in msg_cols
                    and "ZRECEIPTINFO" in _table_columns(cconn, "ZWAMESSAGEINFO")
                )
                msginfo_join = (
                    "LEFT JOIN ZWAMESSAGEINFO msginfo ON msginfo.Z_PK = m.ZMESSAGEINFO"
                    if has_receipt_info
                    else ""
                )
                receipt_col = "msginfo.ZRECEIPTINFO" if has_receipt_info else "NULL"

                batch = []
                for row in cconn.execute(
                    f"""
                    SELECT
                        m.Z_PK AS pk,
                        m.ZCHATSESSION AS chat_pk,
                        m.ZSTANZAID AS stanza_id,
                        m.ZMESSAGEDATE AS msg_date,
                        m.ZISFROMME AS is_from_me,
                        m.ZFROMJID AS from_jid,
                        {gm_jid_col} AS gm_jid,
                        m.ZMESSAGETYPE AS msg_type,
                        {ge_col} AS group_event_type,
                        m.ZTEXT AS text,
                        {star_col} AS is_starred,
                        {cdc_col} AS child_deliv_count,
                        mi.ZMEDIALOCALPATH AS media_local_path,
                        {title_col} AS media_title,
                        {vcard_col} AS vcard_string,
                        {vcard_name_col} AS vcard_name,
                        {lat_col} AS latitude,
                        {lng_col} AS longitude,
                        {dur_col} AS movie_duration,
                        {meta_col} AS media_metadata,
                        {receipt_col} AS receipt_info
                    FROM ZWAMESSAGE m
                    LEFT JOIN ZWAMEDIAITEM mi ON m.ZMEDIAITEM = mi.Z_PK
                    {gm_join}
                    {msginfo_join}
                    WHERE m.ZCHATSESSION IN ({ph})
                    ORDER BY m.ZCHATSESSION, m.ZMESSAGEDATE, m.Z_PK
                    """,
                    target_pks,
                ):
                    chat_jid = pk_to_jid[int(row["chat_pk"])]
                    is_from_me = 1 if row["is_from_me"] else 0
                    msg_type = int(row["msg_type"] or 0)
                    raw_ts = row["msg_date"]
                    sent_ts = (CORE_DATA_EPOCH + float(raw_ts)) if raw_ts is not None else None
                    text = _clean_text(row["text"])

                    stanza_id = _clean_text(row["stanza_id"])
                    if not stanza_id:
                        digest = hashlib.sha256(
                            f"{chat_jid}|{sent_ts}|{is_from_me}|{msg_type}|{text or ''}".encode(
                                "utf-8"
                            )
                        ).hexdigest()[:24]
                        stanza_id = f"syn-{digest}"

                    if stanza_id in companion_stanzas:
                        continue
                    if (
                        ext_chat_db_path is None
                        and msg_type in (1, 2)
                        and int(row["child_deliv_count"] or 0) in (6, 9)
                        and extract_media_quality_tag(row["media_metadata"]) in COMPANION_MEDIA_QUALITY_TAGS
                    ):
                        skipped_companion_stanzas.add(stanza_id)
                        continue

                    # Pre-resolve media path & HD upgrade read-only so archive skip checks
                    # never mutate overlay media/quote/batch counters for already-archived rows.
                    caption = _clean_text(row["media_title"]) if msg_type in (1, 2, 8, 11) else None
                    media_filename = text if msg_type == 8 else None
                    media_rel_path: str | None = None
                    media_size: int | None = None
                    media_mime: str | None = None
                    manifest_hit: tuple[str, int, bytes] | None = None
                    disk_path: Path | None = None
                    raw_local = _clean_text(row["media_local_path"])
                    if raw_local:
                        if manifest_map:
                            candidate = raw_local
                            hit = manifest_map.get(candidate)
                            if hit is None:
                                alt = "Message/" + raw_local.lstrip("/")
                                hit = manifest_map.get(alt)
                                if hit is not None:
                                    candidate = alt
                            if hit is not None:
                                media_rel_path = candidate
                                media_size = hit[1]
                                media_mime = _guess_mime(candidate, _clean_text(row["vcard_string"]), msg_type)
                                manifest_hit = hit
                                if msg_type == 8 and not media_filename:
                                    media_filename = Path(candidate).name
                        elif local_media_root is not None:
                            canonical_rel, disk_path = _resolve_local_media_candidate(local_media_root, raw_local)
                            media_rel_path = canonical_rel
                            media_mime = _guess_mime(canonical_rel, _clean_text(row["vcard_string"]), msg_type)
                            if disk_path is not None:
                                try:
                                    media_size = disk_path.stat().st_size
                                except OSError:
                                    media_size = None
                            if msg_type == 8 and not media_filename:
                                media_filename = Path(canonical_rel).name

                    hd_info = hd_upgrade_by_parent.get(stanza_id)
                    if archive_conn is not None:
                        if chat_jid != cur_arch_chat_jid:
                            cur_arch_chat_jid = chat_jid
                            cur_arch_media = {
                                str(r[0]): int(r[1] or 0)
                                for r in archive_conn.execute(
                                    "SELECT stanza_id, (media_sha256 IS NOT NULL) FROM messages WHERE chat_jid = ?",
                                    (chat_jid,),
                                )
                            }
                        has_local_media = bool(
                            disk_path is not None
                            or (hd_info is not None and hd_info.get("disk_path") is not None)
                        )
                        arch_has_media = cur_arch_media.get(stanza_id)
                        if arch_has_media is not None and (not has_local_media or arch_has_media):
                            skipped_archived += 1
                            continue

                    if manifest_hit is not None and media_rel_path is not None:
                        referenced_files[media_rel_path] = manifest_hit
                    elif disk_path is not None and media_rel_path is not None:
                        local_media_files[media_rel_path] = (disk_path, media_mime)

                    if hd_info is not None:
                        media_rel_path = hd_info["rel_path"]
                        media_size = hd_info["size"]
                        media_mime = hd_info["mime"]
                        if hd_info["manifest_hit"] is not None:
                            referenced_files[media_rel_path] = hd_info["manifest_hit"]
                        elif hd_info["disk_path"] is not None:
                            local_media_files[media_rel_path] = (hd_info["disk_path"], media_mime)
                        hd_parent_upgrades.append((chat_jid, stanza_id, media_rel_path, media_size, media_mime))

                    sender_jid: str | None = None
                    if not is_from_me:
                        if chat_jid.endswith("@g.us"):
                            sender_jid = _clean_text(row["gm_jid"]) or _clean_text(row["from_jid"])
                            if sender_jid == chat_jid:
                                sender_jid = _clean_text(row["gm_jid"])
                        else:
                            sender_jid = _clean_text(row["from_jid"]) or chat_jid
                        sender_jid = _canonicalize_jid(sender_jid, lid_to_pn)
                    sender_name = (
                        "You"
                        if is_from_me
                        else resolve_name(sender_jid)
                    )

                    q_stanza, q_sender, q_preview = extract_quote_metadata(row["media_metadata"])
                    if q_stanza and q_stanza in hd_child_to_parent:
                        q_stanza = hd_child_to_parent[q_stanza]
                    q_sender = _canonicalize_jid(q_sender, lid_to_pn)
                    if q_stanza or q_sender or q_preview:
                        quote_count += 1

                    dur_val = row["movie_duration"]
                    media_duration_s = int(dur_val) if dur_val else None
                    link_title, link_summary = link_cards.get(int(row["pk"]), (None, None))

                    extra_obj: dict[str, Any] | None = None
                    if msg_type == 4:
                        vname = _clean_text(row["vcard_name"])
                        vstr = _clean_text(row["vcard_string"]) or ""
                        phones = []
                        for line in vstr.splitlines():
                            if line.upper().startswith("TEL") and ":" in line:
                                num = line.split(":", 1)[1].strip()
                                if num and num not in phones:
                                    phones.append(num)
                        if not vname:
                            m_fn = re.search(r"^FN:(.*)$", vstr, flags=re.MULTILINE)
                            if m_fn:
                                vname = m_fn.group(1).strip() or None
                        if vname or phones:
                            extra_obj = {"vcard_name": vname or "Contact", "phones": phones}
                    elif msg_type == 5:
                        lat = row["latitude"]
                        lng = row["longitude"]
                        place = _clean_text(row["vcard_name"]) or _clean_text(row["media_title"])
                        has_coords = lat not in (None, 0, 0.0) or lng not in (None, 0, 0.0)
                        if has_coords or place:
                            extra_obj = {
                                "lat": float(lat) if lat is not None else None,
                                "lng": float(lng) if lng is not None else None,
                                "place": place,
                            }
                    elif msg_type == 59:
                        call_info = extract_call_metadata(row["media_metadata"])
                        if call_info is not None:
                            extra_obj = call_info
                    elif msg_type == 46 and row["receipt_info"]:
                        poll = extract_poll_metadata(bytes(row["receipt_info"]))
                        if poll is not None:
                            extra_obj = {"poll": poll}
                            if not text and poll.get("question"):
                                text = poll["question"]
                    elif msg_type in TEMPLATE_MSG_TYPES and row["media_metadata"]:
                        tpl = extract_template_metadata(bytes(row["media_metadata"]))
                        if tpl is not None:
                            if not text and tpl.get("body"):
                                text = tpl["body"]
                            tpl_extra = _template_extra_payload(tpl)
                            if tpl_extra:
                                extra_obj = {"template": tpl_extra}
                    if row["receipt_info"]:
                        reactions = extract_reactions(bytes(row["receipt_info"]))
                        if reactions:
                            if extra_obj is None:
                                extra_obj = {}
                            extra_obj["reactions"] = reactions
                    if extra_obj is not None:
                        _canonicalize_extra_obj(extra_obj, lid_to_pn)
                    extra_json = json.dumps(extra_obj, ensure_ascii=False) if extra_obj else None

                    batch.append(
                        (
                            chat_jid,
                            stanza_id,
                            sent_ts,
                            is_from_me,
                            sender_jid,
                            sender_name,
                            msg_type,
                            int(row["group_event_type"] or 0),
                            text,
                            caption,
                            q_stanza,
                            q_sender,
                            q_preview,
                            link_title,
                            link_summary,
                            media_rel_path,
                            media_mime,
                            media_filename,
                            media_duration_s,
                            media_size,
                            1 if row["is_starred"] else 0,
                            source_id,
                            extra_json,
                        )
                    )
                    msg_count += 1

                    if len(batch) >= 2000:
                        _upsert_messages_batch(vconn, batch)
                        batch.clear()

                if batch:
                    _upsert_messages_batch(vconn, batch)

                if skipped_companion_stanzas:
                    comp_list = list(skipped_companion_stanzas)
                    for i in range(0, len(comp_list), 500):
                        chunk = comp_list[i : i + 500]
                        c_ph = ",".join("?" for _ in chunk)
                        vconn.execute(f"DELETE FROM messages WHERE stanza_id IN ({c_ph})", chunk)

                if is_ios_backup and hd_parent_upgrades:
                    for u_chat, u_stz, u_rel, u_sz, u_mime in hd_parent_upgrades:
                        vconn.execute(
                            """
                            UPDATE messages
                            SET media_sha256 = CASE WHEN media_rel_path != ? THEN NULL ELSE media_sha256 END,
                                media_rel_path = ?,
                                media_size = COALESCE(?, media_size),
                                media_mime = COALESCE(?, media_mime)
                            WHERE chat_jid = ? AND stanza_id = ?
                              AND (media_rel_path IS NULL OR media_rel_path != ?)
                            """,
                            (u_rel, u_rel, u_sz, u_mime, u_chat, u_stz, u_rel),
                        )

            if archive_conn is not None:
                vconn.execute(
                    "DELETE FROM chats WHERE NOT EXISTS (SELECT 1 FROM messages m WHERE m.chat_jid = chats.chat_jid)"
                )

            if is_ios_backup:
                # Scan existing messages in vault so multi-backup comparison stays exact across merges.
                for (rel_path,) in vconn.execute(
                    "SELECT DISTINCT media_rel_path FROM messages WHERE media_rel_path IS NOT NULL"
                ):
                    if rel_path not in referenced_files and rel_path in manifest_map:
                        referenced_files[rel_path] = manifest_map[rel_path]

                # Save manifest entries for referenced files + LID.sqlite / AddressBook (SSOT for extraction & cleanup status).
                vconn.execute("DELETE FROM backup_file_index WHERE source_id = ?", (source_id,))
                bfi_rows = [
                    (source_id, WA_SHARED_DOMAIN, rel, fid, sz, blob)
                    for rel, (fid, sz, blob) in referenced_files.items()
                ]
                if LID_REL_PATH in manifest_map and LID_REL_PATH not in referenced_files:
                    fid, sz, blob = manifest_map[LID_REL_PATH]
                    bfi_rows.append((source_id, WA_SHARED_DOMAIN, LID_REL_PATH, fid, sz, blob))
                if addressbook_manifest_entry is not None:
                    fid, sz, blob = addressbook_manifest_entry
                    bfi_rows.append((source_id, HOME_DOMAIN, ADDRESSBOOK_REL_PATH, fid, sz, blob))

                vconn.executemany(
                    """
                    INSERT INTO backup_file_index (source_id, domain, relative_path, file_id, size, file_blob)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(source_id, domain, relative_path) DO UPDATE SET
                        file_id = excluded.file_id,
                        size = excluded.size,
                        file_blob = excluded.file_blob
                    """,
                    bfi_rows,
                )
            elif local_media_root is not None and (local_media_files or local_avatar_files):
                media_root = vault_dir / "media"
                pending_rels = {
                    r[0]
                    for r in vconn.execute(
                        "SELECT DISTINCT media_rel_path FROM messages "
                        "WHERE media_rel_path IS NOT NULL AND media_sha256 IS NULL"
                    )
                }
                hd_upgrade_by_rel: dict[str, list[tuple[str, str, str | None]]] = {}
                for u_chat, u_stz, u_rel, _u_sz, u_mime in hd_parent_upgrades:
                    hd_upgrade_by_rel.setdefault(u_rel, []).append((u_chat, u_stz, u_mime))
                for rel_path, (disk_path, mime) in local_media_files.items():
                    hd_targets = hd_upgrade_by_rel.get(rel_path)
                    if rel_path not in pending_rels and not hd_targets:
                        continue
                    try:
                        sha, actual_size = _vault_local_media_file(
                            media_root, vconn, source_id, disk_path, rel_path, mime
                        )
                    except OSError:
                        continue
                    vconn.execute(
                        """
                        UPDATE messages
                        SET media_sha256 = ?, media_size = COALESCE(media_size, ?)
                        WHERE media_rel_path = ? AND media_sha256 IS NULL
                        """,
                        (sha, actual_size, rel_path),
                    )
                    if hd_targets:
                        for u_chat, u_stz, u_mime in hd_targets:
                            vconn.execute(
                                """
                                UPDATE messages
                                SET media_rel_path = ?,
                                    media_sha256 = ?,
                                    media_size = ?,
                                    media_mime = COALESCE(?, media_mime)
                                WHERE chat_jid = ? AND stanza_id = ?
                                """,
                                (rel_path, sha, actual_size, u_mime, u_chat, u_stz),
                            )
                    media_vaulted += 1
                    media_vaulted_bytes += actual_size
                pending_avs = {
                    r[0]
                    for r in vconn.execute(
                        "SELECT avatar_rel_path FROM chats WHERE avatar_rel_path IS NOT NULL AND avatar_sha256 IS NULL "
                        "UNION "
                        "SELECT avatar_rel_path FROM contacts WHERE avatar_rel_path IS NOT NULL AND avatar_sha256 IS NULL"
                    )
                }
                for av_rel, av_disk in local_avatar_files.items():
                    if av_rel not in pending_avs:
                        continue
                    try:
                        sha, _ = _vault_local_media_file(
                            media_root, vconn, source_id, av_disk, av_rel, "image/jpeg"
                        )
                    except OSError:
                        continue
                    vconn.execute(
                        "UPDATE chats SET avatar_sha256 = ? WHERE avatar_rel_path = ? AND avatar_sha256 IS NULL",
                        (sha, av_rel),
                    )
                    vconn.execute(
                        "UPDATE contacts SET avatar_sha256 = ? WHERE avatar_rel_path = ? AND avatar_sha256 IS NULL",
                        (sha, av_rel),
                    )

            recompute_chat_stats(
                vconn,
                None if archive_conn is not None else list(pk_to_jid.values()),
            )
            vconn.commit()
        finally:
            if archive_conn is not None:
                archive_conn.close()
            vconn.close()
    finally:
        cconn.close()

    overlay_trimmed: dict[str, Any] | None = None
    if is_ios_backup:
        from wa_vault.layered import resolve_overlay_dir

        resolved_overlay = resolve_overlay_dir(vault_dir, overlay_dir)
        if (resolved_overlay / "vault.sqlite").is_file():
            overlay_trimmed = trim_caught_up_overlay(vault_dir, overlay_dir=overlay_dir)

    total_bytes = sum(sz for _, sz, _ in referenced_files.values()) if is_ios_backup else media_vaulted_bytes
    res: dict[str, Any] = {
        "chats": len(target_pks),
        "messages": msg_count,
        "media_refs": len(referenced_files) if is_ios_backup else len(local_media_files),
        "media_vaulted": media_vaulted,
        "media_bytes": total_bytes,
        "quotes": quote_count,
        "skipped_archived": skipped_archived,
        "account_jid": incoming_account,
        "account_phone": _format_phone_from_jid(incoming_account),
    }
    if overlay_trimmed is not None:
        res["overlay_trimmed"] = overlay_trimmed
    return res


def _upsert_messages_batch(conn: sqlite3.Connection, batch: list[tuple]) -> None:
    conn.executemany(
        """
        INSERT INTO messages (
            chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name,
            msg_type, group_event_type, text, caption,
            quoted_stanza_id, quoted_sender_jid, quoted_preview,
            link_title, link_summary,
            media_rel_path, media_mime, media_filename, media_duration_s, media_size,
            is_starred, source_id, extra_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(chat_jid, stanza_id) DO UPDATE SET
            sent_ts = COALESCE(messages.sent_ts, excluded.sent_ts),
            sender_jid = COALESCE(messages.sender_jid, excluded.sender_jid),
            sender_name = COALESCE(excluded.sender_name, messages.sender_name),
            text = COALESCE(messages.text, excluded.text),
            caption = COALESCE(messages.caption, excluded.caption),
            quoted_stanza_id = COALESCE(messages.quoted_stanza_id, excluded.quoted_stanza_id),
            quoted_sender_jid = COALESCE(messages.quoted_sender_jid, excluded.quoted_sender_jid),
            quoted_preview = COALESCE(messages.quoted_preview, excluded.quoted_preview),
            link_title = COALESCE(messages.link_title, excluded.link_title),
            link_summary = COALESCE(messages.link_summary, excluded.link_summary),
            media_rel_path = COALESCE(messages.media_rel_path, excluded.media_rel_path),
            media_mime = COALESCE(messages.media_mime, excluded.media_mime),
            media_filename = COALESCE(messages.media_filename, excluded.media_filename),
            media_duration_s = COALESCE(messages.media_duration_s, excluded.media_duration_s),
            media_size = COALESCE(messages.media_size, excluded.media_size),
            is_starred = MAX(messages.is_starred, excluded.is_starred),
            extra_json = COALESCE(excluded.extra_json, messages.extra_json)
        """,
        batch,
    )


def apply_contact_enrichment(
    vconn: sqlite3.Connection,
    lid_db_path: Path | None = None,
    addressbook_db_path: Path | None = None,
) -> int:
    """Enrich contacts, DM chat names, group members, and message senders from LID + AddressBook."""
    lid_map = _load_lid_map(lid_db_path) if lid_db_path else {}
    ab_contacts = _load_addressbook_contacts(addressbook_db_path) if addressbook_db_path else {}
    if not lid_map and not ab_contacts:
        return 0

    lid_to_pn = {
        k: v
        for k, v in lid_map.items()
        if isinstance(k, str)
        and isinstance(v, str)
        and k.endswith("@lid")
        and v.endswith("@s.whatsapp.net")
    }
    if lid_to_pn:
        _persist_lid_mappings(vconn, lid_to_pn)

    c_map: dict[str, dict[str, Any]] = {}
    for row in vconn.execute(
        "SELECT jid, display_name, push_name, phone_number, about_text, avatar_rel_path, avatar_sha256 FROM contacts"
    ):
        c_map[str(row["jid"])] = dict(row)

    def _phone_jid(jid: str) -> str | None:
        if jid.endswith("@s.whatsapp.net"):
            return jid
        peer = lid_map.get(jid)
        if peer and peer.endswith("@s.whatsapp.net"):
            return peer
        return None

    candidate_jids: set[str] = set(c_map.keys())
    for (cjid,) in vconn.execute("SELECT chat_jid FROM chats WHERE chat_type = 'dm'"):
        candidate_jids.add(str(cjid))
    for (mjid,) in vconn.execute("SELECT DISTINCT member_jid FROM group_members"):
        candidate_jids.add(str(mjid))
    for (sjid,) in vconn.execute("SELECT DISTINCT sender_jid FROM messages WHERE sender_jid IS NOT NULL"):
        candidate_jids.add(str(sjid))

    updated = 0
    for jid in sorted(candidate_jids):
        if jid.endswith("@g.us"):
            continue
        cur = c_map.get(jid, {
            "jid": jid,
            "display_name": None,
            "push_name": None,
            "phone_number": None,
            "about_text": None,
            "avatar_rel_path": None,
            "avatar_sha256": None,
        })
        peer_c = c_map.get(lid_map.get(jid, "")) or {}
        pjid = _phone_jid(jid)
        ab_name = _lookup_addressbook_name(ab_contacts, pjid) if pjid else None
        new_display = cur.get("display_name")
        if not new_display or _is_phone_like(new_display):
            peer_disp = peer_c.get("display_name")
            if peer_disp and not _is_phone_like(peer_disp):
                new_display = peer_disp
            elif ab_name:
                new_display = ab_name
        new_push = cur.get("push_name") or peer_c.get("push_name")
        new_phone = cur.get("phone_number") or peer_c.get("phone_number") or (_format_phone_from_jid(pjid) if pjid else None)
        new_about = cur.get("about_text") or peer_c.get("about_text")
        new_av_rel = cur.get("avatar_rel_path") or peer_c.get("avatar_rel_path")
        new_av_sha = cur.get("avatar_sha256") or peer_c.get("avatar_sha256")

        if jid not in c_map:
            if any((new_display, new_push, new_phone, new_about, new_av_rel, new_av_sha)):
                vconn.execute(
                    """
                    INSERT INTO contacts (jid, display_name, push_name, phone_number, about_text, avatar_rel_path, avatar_sha256)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(jid) DO UPDATE SET
                        display_name = COALESCE(excluded.display_name, contacts.display_name),
                        push_name = COALESCE(excluded.push_name, contacts.push_name),
                        phone_number = COALESCE(excluded.phone_number, contacts.phone_number),
                        about_text = COALESCE(excluded.about_text, contacts.about_text),
                        avatar_rel_path = COALESCE(excluded.avatar_rel_path, contacts.avatar_rel_path),
                        avatar_sha256 = COALESCE(excluded.avatar_sha256, contacts.avatar_sha256)
                    """,
                    (jid, new_display, new_push, new_phone, new_about, new_av_rel, new_av_sha),
                )
                c_map[jid] = {
                    "jid": jid,
                    "display_name": new_display,
                    "push_name": new_push,
                    "phone_number": new_phone,
                    "about_text": new_about,
                    "avatar_rel_path": new_av_rel,
                    "avatar_sha256": new_av_sha,
                }
                updated += 1
        elif (
            new_display != cur.get("display_name")
            or new_push != cur.get("push_name")
            or new_phone != cur.get("phone_number")
            or new_about != cur.get("about_text")
            or new_av_rel != cur.get("avatar_rel_path")
            or new_av_sha != cur.get("avatar_sha256")
        ):
            vconn.execute(
                """
                UPDATE contacts SET
                    display_name = ?, push_name = ?, phone_number = ?,
                    about_text = ?, avatar_rel_path = ?, avatar_sha256 = ?
                WHERE jid = ?
                """,
                (new_display, new_push, new_phone, new_about, new_av_rel, new_av_sha, jid),
            )
            cur.update({
                "display_name": new_display,
                "push_name": new_push,
                "phone_number": new_phone,
                "about_text": new_about,
                "avatar_rel_path": new_av_rel,
                "avatar_sha256": new_av_sha,
            })
            updated += 1

    def _best_name(jid: str) -> str | None:
        c = c_map.get(jid)
        if c:
            if c.get("display_name") and not _is_phone_like(c["display_name"]):
                return c["display_name"]
            if c.get("push_name") and _is_valid_pushname(c["push_name"]):
                return c["push_name"]
        peer = lid_map.get(jid)
        if peer and peer in c_map:
            pc = c_map[peer]
            if pc.get("display_name") and not _is_phone_like(pc["display_name"]):
                return pc["display_name"]
            if pc.get("push_name") and _is_valid_pushname(pc["push_name"]):
                return pc["push_name"]
        pjid = _phone_jid(jid)
        if pjid:
            ab = _lookup_addressbook_name(ab_contacts, pjid)
            if ab:
                return ab
        return None

    for row in vconn.execute("SELECT chat_jid, display_name FROM chats WHERE chat_type = 'dm'").fetchall():
        cjid = str(row["chat_jid"])
        cur_name = row["display_name"]
        if _is_phone_like(cur_name):
            bn = _best_name(cjid)
            if bn and not _is_phone_like(bn):
                vconn.execute("UPDATE chats SET display_name = ? WHERE chat_jid = ?", (bn, cjid))
                updated += 1

    for row in vconn.execute("SELECT chat_jid, member_jid, display_name FROM group_members").fetchall():
        mjid = str(row["member_jid"])
        cur_name = row["display_name"]
        bn = _best_name(mjid)
        if bn and (not cur_name or _is_phone_like(cur_name)):
            vconn.execute(
                "UPDATE group_members SET display_name = ? WHERE chat_jid = ? AND member_jid = ?",
                (bn, row["chat_jid"], mjid),
            )
            updated += 1

    for row in vconn.execute(
        "SELECT DISTINCT sender_jid, sender_name FROM messages WHERE is_from_me = 0 AND sender_jid IS NOT NULL"
    ).fetchall():
        sjid = str(row["sender_jid"])
        cur_name = row["sender_name"]
        bn = _best_name(sjid)
        if bn and (not cur_name or _is_phone_like(cur_name)):
            cur = vconn.execute(
                "UPDATE messages SET sender_name = ? WHERE sender_jid = ? AND is_from_me = 0 AND (sender_name IS NULL OR sender_name = ?)",
                (bn, sjid, cur_name),
            )
            updated += cur.rowcount

    return updated


def _canonicalize_existing_vault_lids(
    vconn: sqlite3.Connection, lid_to_pn: dict[str, str]
) -> dict[str, int]:
    """Merge mapped @lid identities into canonical <phone>@s.whatsapp.net rows across vault tables."""
    contacts_merged = 0
    group_members_merged = 0
    messages_sender_canonicalized = 0
    extra_json_canonicalized = 0

    if not lid_to_pn:
        return {
            "lid_map_size": 0,
            "contacts_merged": 0,
            "group_members_merged": 0,
            "messages_sender_canonicalized": 0,
            "extra_json_canonicalized": 0,
        }

    def _non_raw_display(val: str | None) -> str | None:
        if not val:
            return None
        s = _strip_bidi(str(val))
        if not s or _is_phone_like(s):
            return None
        return s

    def _non_raw_push(val: str | None) -> str | None:
        if not val:
            return None
        s = _strip_bidi(str(val))
        if not s or _is_phone_like(s) or _is_protobuf_b64_blob(s):
            return None
        return s

    def _non_empty(val: str | None) -> str | None:
        if not val:
            return None
        s = str(val).strip()
        return s or None

    chat_jids = {r[0] for r in vconn.execute("SELECT chat_jid FROM chats").fetchall()}
    existing_contacts: dict[str, dict[str, Any]] = {
        str(r["jid"]): dict(r)
        for r in vconn.execute(
            "SELECT jid, display_name, push_name, phone_number, about_text, avatar_rel_path, avatar_sha256 "
            "FROM contacts"
        ).fetchall()
    }

    # 1. Merge mapped @lid contacts -> pn_jid
    for lid_jid, lid_row in list(existing_contacts.items()):
        if not lid_jid.endswith("@lid"):
            continue
        pn_jid = _canonicalize_jid(lid_jid, lid_to_pn)
        if not pn_jid or pn_jid == lid_jid:
            continue

        pn_row = existing_contacts.get(pn_jid)
        merged = {
            "jid": pn_jid,
            "display_name": (
                _non_raw_display(pn_row.get("display_name") if pn_row else None)
                or _non_raw_display(lid_row.get("display_name"))
            ),
            "push_name": (
                _non_raw_push(pn_row.get("push_name") if pn_row else None)
                or _non_raw_push(lid_row.get("push_name"))
            ),
            "phone_number": (
                _non_empty(pn_row.get("phone_number") if pn_row else None)
                or _non_empty(lid_row.get("phone_number"))
                or _format_phone_from_jid(pn_jid)
            ),
            "about_text": (
                _non_empty(pn_row.get("about_text") if pn_row else None)
                or _non_empty(lid_row.get("about_text"))
            ),
            "avatar_rel_path": (
                _non_empty(pn_row.get("avatar_rel_path") if pn_row else None)
                or _non_empty(lid_row.get("avatar_rel_path"))
            ),
            "avatar_sha256": (
                _non_empty(pn_row.get("avatar_sha256") if pn_row else None)
                or _non_empty(lid_row.get("avatar_sha256"))
            ),
        }
        vconn.execute(
            """
            INSERT INTO contacts (jid, display_name, push_name, phone_number, about_text, avatar_rel_path, avatar_sha256)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(jid) DO UPDATE SET
                display_name = excluded.display_name,
                push_name = excluded.push_name,
                phone_number = excluded.phone_number,
                about_text = excluded.about_text,
                avatar_rel_path = excluded.avatar_rel_path,
                avatar_sha256 = excluded.avatar_sha256
            """,
            (
                pn_jid,
                merged["display_name"],
                merged["push_name"],
                merged["phone_number"],
                merged["about_text"],
                merged["avatar_rel_path"],
                merged["avatar_sha256"],
            ),
        )
        existing_contacts[pn_jid] = merged
        if lid_jid in chat_jids:
            # Keep DM chat's contact row synced so chats.chat_jid never orphans.
            vconn.execute(
                """
                UPDATE contacts
                SET display_name = ?, push_name = ?, phone_number = ?,
                    about_text = ?, avatar_rel_path = ?, avatar_sha256 = ?
                WHERE jid = ?
                """,
                (
                    merged["display_name"],
                    merged["push_name"],
                    merged["phone_number"],
                    merged["about_text"],
                    merged["avatar_rel_path"],
                    merged["avatar_sha256"],
                    lid_jid,
                ),
            )
            chat_row = vconn.execute(
                "SELECT display_name, avatar_rel_path, avatar_sha256 FROM chats WHERE chat_jid = ?",
                (lid_jid,),
            ).fetchone()
            if chat_row:
                new_chat_dn = chat_row["display_name"]
                if _is_phone_like(new_chat_dn):
                    best = merged["display_name"] or merged["push_name"]
                    if best and not _is_phone_like(best):
                        new_chat_dn = best
                vconn.execute(
                    """
                    UPDATE chats
                    SET display_name = ?,
                        avatar_rel_path = COALESCE(avatar_rel_path, ?),
                        avatar_sha256 = COALESCE(avatar_sha256, ?)
                    WHERE chat_jid = ?
                    """,
                    (
                        new_chat_dn,
                        merged["avatar_rel_path"],
                        merged["avatar_sha256"],
                        lid_jid,
                    ),
                )
        else:
            vconn.execute("DELETE FROM contacts WHERE jid = ?", (lid_jid,))
            existing_contacts.pop(lid_jid, None)
        contacts_merged += 1

    # 2. Merge mapped @lid group_members -> (chat_jid, pn_jid)
    lid_gm_rows = vconn.execute(
        """
        SELECT chat_jid, member_jid, display_name, member_tag, is_admin, is_active
        FROM group_members
        WHERE member_jid LIKE '%@lid'
        """
    ).fetchall()
    for gm in lid_gm_rows:
        chat_jid = str(gm["chat_jid"])
        lid_jid = str(gm["member_jid"])
        pn_jid = _canonicalize_jid(lid_jid, lid_to_pn)
        if not pn_jid or pn_jid == lid_jid:
            continue

        lid_active = int(gm["is_active"] or 0)
        lid_admin = int(gm["is_admin"] or 0)
        lid_tag = gm["member_tag"]
        lid_dn = _non_raw_display(gm["display_name"])
        pn_contact_dn = _non_raw_display((existing_contacts.get(pn_jid) or {}).get("display_name"))

        pn_gm = vconn.execute(
            """
            SELECT display_name, member_tag, is_admin, is_active
            FROM group_members
            WHERE chat_jid = ? AND member_jid = ?
            """,
            (chat_jid, pn_jid),
        ).fetchone()
        if pn_gm is None:
            merged_dn = pn_contact_dn or lid_dn
            vconn.execute(
                """
                UPDATE group_members
                SET member_jid = ?, display_name = ?
                WHERE chat_jid = ? AND member_jid = ?
                """,
                (pn_jid, merged_dn, chat_jid, lid_jid),
            )
        else:
            pn_active = int(pn_gm["is_active"] or 0)
            pn_admin = int(pn_gm["is_admin"] or 0)
            pn_tag = pn_gm["member_tag"]
            pn_dn = _non_raw_display(pn_gm["display_name"])
            if lid_active and not pn_active and lid_tag:
                merged_tag = lid_tag
            elif pn_active and not lid_active and pn_tag:
                merged_tag = pn_tag
            else:
                merged_tag = pn_tag or lid_tag
            merged_dn = pn_contact_dn or pn_dn or lid_dn
            vconn.execute(
                """
                UPDATE group_members
                SET display_name = ?, member_tag = ?, is_admin = ?, is_active = ?
                WHERE chat_jid = ? AND member_jid = ?
                """,
                (
                    merged_dn,
                    merged_tag,
                    max(pn_admin, lid_admin),
                    max(pn_active, lid_active),
                    chat_jid,
                    pn_jid,
                ),
            )
            vconn.execute(
                "DELETE FROM group_members WHERE chat_jid = ? AND member_jid = ?",
                (chat_jid, lid_jid),
            )
        group_members_merged += 1

    # 3. Canonicalize chats.creator_jid and chats.owner_jid
    for crow in vconn.execute(
        "SELECT chat_jid, creator_jid, owner_jid FROM chats "
        "WHERE creator_jid LIKE '%@lid' OR owner_jid LIKE '%@lid'"
    ).fetchall():
        new_creator = _canonicalize_jid(crow["creator_jid"], lid_to_pn)
        new_owner = _canonicalize_jid(crow["owner_jid"], lid_to_pn)
        if new_creator != crow["creator_jid"] or new_owner != crow["owner_jid"]:
            vconn.execute(
                "UPDATE chats SET creator_jid = ?, owner_jid = ? WHERE chat_jid = ?",
                (new_creator, new_owner, crow["chat_jid"]),
            )

    # 4. Single-pass scan & PK update for messages (sender_jid, sender_name, quoted_sender_jid, extra_json)
    msg_updates: list[tuple[str | None, str | None, str | None, str | None, int]] = []
    for mrow in vconn.execute(
        """
        SELECT id, sender_jid, sender_name, quoted_sender_jid, extra_json
        FROM messages
        WHERE sender_jid LIKE '%@lid'
           OR quoted_sender_jid LIKE '%@lid'
           OR extra_json LIKE '%@lid%'
        """
    ):
        old_sender = mrow["sender_jid"]
        old_sname = mrow["sender_name"]
        old_qsender = mrow["quoted_sender_jid"]
        old_extra = mrow["extra_json"]

        new_sender = _canonicalize_jid(old_sender, lid_to_pn) if old_sender else None
        new_sname = old_sname
        if old_sender and new_sender and new_sender != old_sender:
            messages_sender_canonicalized += 1
            if old_sname and (old_sname == old_sender or str(old_sname).strip().endswith("@lid")):
                c_entry = existing_contacts.get(new_sender) or {}
                new_sname = (
                    _non_raw_display(c_entry.get("display_name"))
                    or _non_raw_push(c_entry.get("push_name"))
                )

        new_qsender = _canonicalize_jid(old_qsender, lid_to_pn) if old_qsender else None

        new_extra = old_extra
        if old_extra and "@lid" in old_extra:
            try:
                extra_obj = json.loads(old_extra)
            except json.JSONDecodeError:
                extra_obj = None
            if isinstance(extra_obj, dict) and _canonicalize_extra_obj(extra_obj, lid_to_pn):
                new_extra = json.dumps(extra_obj, ensure_ascii=False)
                extra_json_canonicalized += 1

        if (
            new_sender != old_sender
            or new_sname != old_sname
            or new_qsender != old_qsender
            or new_extra != old_extra
        ):
            msg_updates.append((new_sender, new_sname, new_qsender, new_extra, int(mrow["id"])))

        if len(msg_updates) >= 5000:
            vconn.executemany(
                """
                UPDATE messages
                SET sender_jid = ?, sender_name = ?, quoted_sender_jid = ?, extra_json = ?
                WHERE id = ?
                """,
                msg_updates,
            )
            msg_updates.clear()

    if msg_updates:
        vconn.executemany(
            """
            UPDATE messages
            SET sender_jid = ?, sender_name = ?, quoted_sender_jid = ?, extra_json = ?
            WHERE id = ?
            """,
            msg_updates,
        )

    return {
        "lid_map_size": len(lid_to_pn),
        "contacts_merged": contacts_merged,
        "group_members_merged": group_members_merged,
        "messages_sender_canonicalized": messages_sender_canonicalized,
        "extra_json_canonicalized": extra_json_canonicalized,
    }


def refresh_vault_metadata_from_chatstorage(
    vault_dir: Path,
    chat_db_path: Path,
    lid_db_path: Path | None = None,
    contacts_db_path: Path | None = None,
) -> dict[str, int]:
    """Non-destructively canonicalize @lid identities and refresh member_tag, push_names, polls, and reactions.

    Preserves all media_blobs, media_sha256, sources, backup_file_index, and resolved AddressBook/LID names.
    """
    init_vault_db(vault_dir)
    cconn = sqlite3.connect(f"file:{chat_db_path}?mode=ro", uri=True)
    cconn.row_factory = sqlite3.Row
    vconn = connect_vault(vault_dir)

    canon_stats = {
        "lid_map_size": 0,
        "contacts_merged": 0,
        "group_members_merged": 0,
        "messages_sender_canonicalized": 0,
        "extra_json_canonicalized": 0,
    }
    member_tags_updated = 0
    contacts_cleaned = 0
    group_members_cleaned = 0
    push_names_updated = 0
    push_names_cleaned = 0
    chats_cleaned = 0
    messages_sender_names_cleaned = 0
    polls_updated = 0
    reactions_updated = 0
    poll_texts_updated = 0

    try:
        tables = {
            r[0]
            for r in cconn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        msg_cols = _table_columns(cconn, "ZWAMESSAGE") if "ZWAMESSAGE" in tables else set()

        # 0. Unified canonical identity resolution (@lid -> @s.whatsapp.net)
        lid_to_pn: dict[str, str] = {}
        has_lid_table = (
            vconn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='lid_mappings'"
            ).fetchone()
            is not None
        )
        if has_lid_table:
            for row in vconn.execute(
                "SELECT lid_jid, canonical_jid FROM lid_mappings "
                "WHERE lid_jid IS NOT NULL AND canonical_jid IS NOT NULL"
            ):
                lk, cv = str(row[0]).strip(), str(row[1]).strip()
                if lk.endswith("@lid") and cv.endswith("@s.whatsapp.net"):
                    lid_to_pn[lk] = cv
        for k, v in _extract_chatstorage_lid_map(cconn).items():
            lid_to_pn.setdefault(k, v)
        c2_path = contacts_db_path
        if c2_path is None:
            sibling = chat_db_path.parent / "ContactsV2.sqlite"
            if sibling.is_file():
                c2_path = sibling
        if c2_path is not None:
            for k, v in _extract_contactsv2_lid_map(c2_path).items():
                lid_to_pn.setdefault(k, v)
        if lid_db_path:
            for k, v in _load_lid_map(lid_db_path).items():
                if k.endswith("@lid") and v.endswith("@s.whatsapp.net"):
                    lid_to_pn[k] = v
        _persist_lid_mappings(vconn, lid_to_pn)
        canon_stats = _canonicalize_existing_vault_lids(vconn, lid_to_pn)

        # 1. Per-group member tags & leaked-tag cleanup
        member_tags: dict[tuple[str, str], str] = {}
        member_tag_is_active: dict[tuple[str, str], int] = {}
        leaked_tags: dict[str, set[str]] = {}
        if "ZWAGROUPMEMBER" in tables and "ZWACHATSESSION" in tables:
            gm_cols = _table_columns(cconn, "ZWAGROUPMEMBER")
            if "ZCHATSESSION" in gm_cols and "ZMEMBERJID" in gm_cols:
                name_expr = "gm.ZCONTACTNAME" if "ZCONTACTNAME" in gm_cols else "NULL"
                first_expr = "gm.ZFIRSTNAME" if "ZFIRSTNAME" in gm_cols else "NULL"
                active_expr = "gm.ZISACTIVE" if "ZISACTIVE" in gm_cols else "1"
                for chat_jid, mjid, cname, fname, is_active in cconn.execute(
                    f"""
                    SELECT cs.ZCONTACTJID AS chat_jid, gm.ZMEMBERJID AS member_jid,
                           {name_expr} AS cname, {first_expr} AS fname, {active_expr} AS is_active
                    FROM ZWAGROUPMEMBER gm
                    JOIN ZWACHATSESSION cs ON cs.Z_PK = gm.ZCHATSESSION
                    WHERE cs.ZCONTACTJID IS NOT NULL AND gm.ZMEMBERJID IS NOT NULL
                    """
                ):
                    c_jid = str(chat_jid)
                    m_jid = _canonicalize_jid(str(mjid), lid_to_pn) or str(mjid)
                    active_flag = 1 if is_active else 0
                    fname_enc = _is_encoded_member_tag(fname)
                    cname_enc = _is_encoded_member_tag(cname)
                    tag = (
                        _decode_encoded_name(fname)
                        if fname_enc
                        else (_decode_encoded_name(cname) if cname_enc else None)
                    )
                    if tag:
                        prev_active = member_tag_is_active.get((c_jid, m_jid), -1)
                        if active_flag >= prev_active:
                            member_tags[(c_jid, m_jid)] = tag
                            member_tag_is_active[(c_jid, m_jid)] = active_flag
                        leaked_tags.setdefault(m_jid, set()).add(tag)
                    if fname_enc and fname:
                        leaked_tags.setdefault(m_jid, set()).add(_strip_bidi(str(fname)))
                    if cname_enc and cname:
                        leaked_tags.setdefault(m_jid, set()).add(_strip_bidi(str(cname)))

        for (c_jid, m_jid), tag in member_tags.items():
            cur = vconn.execute(
                """
                UPDATE group_members
                SET member_tag = ?
                WHERE chat_jid = ? AND member_jid = ? AND COALESCE(member_tag, '') != ?
                """,
                (tag, c_jid, m_jid, tag),
            )
            member_tags_updated += cur.rowcount

        for m_jid, tags in leaked_tags.items():
            crow = vconn.execute(
                "SELECT display_name FROM contacts WHERE jid = ?",
                (m_jid,),
            ).fetchone()
            if crow and crow["display_name"] and crow["display_name"] in tags:
                vconn.execute(
                    "UPDATE contacts SET display_name = NULL WHERE jid = ?",
                    (m_jid,),
                )
                contacts_cleaned += 1

        for gm_row in vconn.execute(
            """
            SELECT gm.chat_jid, gm.member_jid, gm.display_name,
                   c.display_name AS c_display_name, c.push_name AS c_push_name
            FROM group_members gm
            LEFT JOIN contacts c ON c.jid = gm.member_jid
            """
        ).fetchall():
            m_jid = str(gm_row["member_jid"])
            gm_dn = gm_row["display_name"]
            c_dn = gm_row["c_display_name"]
            c_pn = gm_row["c_push_name"]
            m_leaked = leaked_tags.get(m_jid, set())
            is_bad = bool(
                gm_dn
                and (
                    gm_dn in m_leaked
                    or gm_dn.endswith(("@lid", "@s.whatsapp.net"))
                    or (not c_dn and c_pn and gm_dn == c_pn)
                )
            )
            if is_bad:
                replacement = (
                    c_dn
                    if (
                        c_dn
                        and c_dn not in m_leaked
                        and not c_dn.endswith(("@lid", "@s.whatsapp.net"))
                    )
                    else None
                )
                vconn.execute(
                    "UPDATE group_members SET display_name = ? WHERE chat_jid = ? AND member_jid = ?",
                    (replacement, gm_row["chat_jid"], m_jid),
                )
                group_members_cleaned += 1

        # 2. Push names SSOT from ZWAPROFILEPUSHNAME & cleanup of ZWAMESSAGE.ZPUSHNAME blobs
        profile_push_map: dict[str, str] = {}
        direct_push_jids: set[str] = set()
        clean_profile_push_values: set[str] = set()
        if "ZWAPROFILEPUSHNAME" in tables:
            for jid, pname in cconn.execute("SELECT ZJID, ZPUSHNAME FROM ZWAPROFILEPUSHNAME"):
                if not jid or not pname:
                    continue
                cleaned_pn = _decode_encoded_name(str(pname))
                if cleaned_pn and not _is_phone_like(cleaned_pn):
                    raw_jid = str(jid).strip()
                    canon_jid = _canonicalize_jid(raw_jid, lid_to_pn) or raw_jid
                    if raw_jid == canon_jid:
                        profile_push_map[canon_jid] = cleaned_pn
                        direct_push_jids.add(canon_jid)
                    elif canon_jid not in direct_push_jids:
                        profile_push_map.setdefault(canon_jid, cleaned_pn)
                    clean_profile_push_values.add(cleaned_pn)

        msg_push_names: set[str] = set()
        if "ZWAMESSAGE" in tables and "ZPUSHNAME" in msg_cols:
            for (raw_pn,) in cconn.execute(
                "SELECT DISTINCT ZPUSHNAME FROM ZWAMESSAGE WHERE ZPUSHNAME IS NOT NULL AND ZPUSHNAME != ''"
            ):
                s = _strip_bidi(str(raw_pn))
                if s:
                    msg_push_names.add(s)

        msg_zpush_junk: set[str] = msg_push_names - clean_profile_push_values

        def _is_zpush_junk(val: str | None) -> bool:
            if not val:
                return False
            s = _strip_bidi(str(val))
            if not s or s in clean_profile_push_values:
                return False
            if s.endswith("@lid") or _is_protobuf_b64_blob(s):
                return True
            return (
                s in msg_zpush_junk
                and " " not in s
                and bool(re.match(r"^[A-Za-z0-9+/=_-]{4,}$", s))
                and not re.match(r"^[A-Z][a-z]+$", s)
                and not re.match(r"^[a-z0-9]+$", s)
            )

        for jid, clean_pn in profile_push_map.items():
            cur = vconn.execute(
                """
                UPDATE contacts
                SET push_name = ?
                WHERE jid = ? AND COALESCE(push_name, '') != ?
                """,
                (clean_pn, jid, clean_pn),
            )
            push_names_updated += cur.rowcount

        for crow in vconn.execute(
            "SELECT jid, push_name FROM contacts WHERE push_name IS NOT NULL AND push_name != ''"
        ).fetchall():
            jid = str(crow["jid"])
            cur_pn = str(crow["push_name"]).strip()
            if _is_zpush_junk(cur_pn):
                vconn.execute(
                    "UPDATE contacts SET push_name = NULL WHERE jid = ?",
                    (jid,),
                )
                push_names_cleaned += 1

        # 2b. Clean poisoned chats.display_name (DM) & messages.sender_name using canonical contacts
        contacts_by_jid: dict[str, dict[str, str | None]] = {}
        for crow in vconn.execute(
            "SELECT jid, display_name, push_name, phone_number FROM contacts"
        ).fetchall():
            dn = _strip_bidi(str(crow["display_name"])) if crow["display_name"] else None
            if dn and (_is_zpush_junk(dn) or dn.endswith(("@lid", "@s.whatsapp.net"))):
                dn = None
            pn = _strip_bidi(str(crow["push_name"])) if crow["push_name"] else None
            if pn and (_is_zpush_junk(pn) or pn.endswith(("@lid", "@s.whatsapp.net"))):
                pn = None
            ph = _strip_bidi(str(crow["phone_number"])) if crow["phone_number"] else None
            contacts_by_jid[str(crow["jid"])] = {
                "display_name": dn or None,
                "push_name": pn or None,
                "phone_number": ph or None,
            }

        for drow in vconn.execute(
            "SELECT chat_jid, display_name FROM chats WHERE chat_type = 'dm'"
        ).fetchall():
            cur_dn = str(drow["display_name"]).strip() if drow["display_name"] else ""
            if not _is_zpush_junk(cur_dn):
                continue
            chat_jid = str(drow["chat_jid"])
            canon_jid = _canonicalize_jid(chat_jid, lid_to_pn) or chat_jid
            c_entry = contacts_by_jid.get(canon_jid) or contacts_by_jid.get(chat_jid) or {}
            new_dn = (
                c_entry.get("display_name")
                or c_entry.get("push_name")
                or c_entry.get("phone_number")
                or _format_phone_from_jid(canon_jid)
                or _format_phone_from_jid(chat_jid)
                or ("WhatsApp Member" if is_lid_jid(canon_jid) else canon_jid)
            )
            if new_dn != cur_dn:
                vconn.execute(
                    "UPDATE chats SET display_name = ? WHERE chat_jid = ?",
                    (new_dn, chat_jid),
                )
                chats_cleaned += 1

        msg_name_updates: list[tuple[str | None, int]] = []
        for mrow in vconn.execute(
            "SELECT id, sender_jid, sender_name, is_from_me FROM messages "
            "WHERE sender_name IS NOT NULL AND sender_name != ''"
        ):
            sn = str(mrow["sender_name"]).strip()
            if not _is_zpush_junk(sn):
                continue
            if mrow["is_from_me"]:
                new_sn: str | None = "You"
            else:
                sjid = str(mrow["sender_jid"]) if mrow["sender_jid"] else None
                if sjid:
                    sjid = _canonicalize_jid(sjid, lid_to_pn) or sjid
                c_entry = contacts_by_jid.get(sjid) if sjid else None
                new_sn = (
                    (c_entry.get("display_name") or c_entry.get("push_name"))
                    if c_entry
                    else None
                )
            msg_name_updates.append((new_sn, int(mrow["id"])))
            messages_sender_names_cleaned += 1
            if len(msg_name_updates) >= 5000:
                vconn.executemany(
                    "UPDATE messages SET sender_name = ? WHERE id = ?",
                    msg_name_updates,
                )
                msg_name_updates.clear()
        if msg_name_updates:
            vconn.executemany(
                "UPDATE messages SET sender_name = ? WHERE id = ?",
                msg_name_updates,
            )

        # 3. Polls & reactions from ZWAMESSAGEINFO.ZRECEIPTINFO
        has_receipt_info = (
            "ZWAMESSAGE" in tables
            and "ZWACHATSESSION" in tables
            and "ZWAMESSAGEINFO" in tables
            and "ZMESSAGEINFO" in msg_cols
            and "ZRECEIPTINFO" in _table_columns(cconn, "ZWAMESSAGEINFO")
        )
        if has_receipt_info:
            for row in cconn.execute(
                """
                SELECT cs.ZCONTACTJID AS chat_jid,
                       m.ZSTANZAID AS stanza_id,
                       m.ZMESSAGETYPE AS msg_type,
                       mi.ZRECEIPTINFO AS receipt_info
                FROM ZWAMESSAGE m
                JOIN ZWACHATSESSION cs ON cs.Z_PK = m.ZCHATSESSION
                JOIN ZWAMESSAGEINFO mi ON mi.Z_PK = m.ZMESSAGEINFO
                WHERE mi.ZRECEIPTINFO IS NOT NULL
                  AND m.ZSTANZAID IS NOT NULL
                  AND cs.ZCONTACTJID IS NOT NULL
                """
            ):
                chat_jid = str(row["chat_jid"])
                stanza_id = str(row["stanza_id"])
                msg_type = int(row["msg_type"] or 0)
                receipt_blob = bytes(row["receipt_info"])
                poll = extract_poll_metadata(receipt_blob) if msg_type == 46 else None
                reactions = extract_reactions(receipt_blob)
                if poll is None and not reactions:
                    continue

                tmp_extra: dict[str, Any] = {}
                if poll is not None:
                    tmp_extra["poll"] = poll
                if reactions:
                    tmp_extra["reactions"] = reactions
                _canonicalize_extra_obj(tmp_extra, lid_to_pn)
                poll = tmp_extra.get("poll")
                reactions = tmp_extra.get("reactions") or []

                vrow = vconn.execute(
                    "SELECT id, text, extra_json FROM messages WHERE chat_jid = ? AND stanza_id = ?",
                    (chat_jid, stanza_id),
                ).fetchone()
                if not vrow:
                    continue

                extra_obj: dict[str, Any] = {}
                if vrow["extra_json"]:
                    try:
                        parsed = json.loads(vrow["extra_json"])
                        if isinstance(parsed, dict):
                            extra_obj = parsed
                    except json.JSONDecodeError:
                        extra_obj = {}

                if poll is not None and extra_obj.get("poll") != poll:
                    extra_obj["poll"] = poll
                    polls_updated += 1
                if reactions and extra_obj.get("reactions") != reactions:
                    extra_obj["reactions"] = reactions
                    reactions_updated += 1

                new_extra_json = json.dumps(extra_obj, ensure_ascii=False)
                need_text_update = bool(
                    poll is not None
                    and poll.get("question")
                    and not (vrow["text"] or "").strip()
                )
                if need_text_update:
                    vconn.execute(
                        "UPDATE messages SET extra_json = ?, text = ? WHERE id = ?",
                        (new_extra_json, poll["question"], vrow["id"]),
                    )
                    poll_texts_updated += 1
                elif new_extra_json != vrow["extra_json"]:
                    vconn.execute(
                        "UPDATE messages SET extra_json = ? WHERE id = ?",
                        (new_extra_json, vrow["id"]),
                    )

        # 4. Rebuild FTS if poll texts were updated
        if poll_texts_updated > 0:
            vconn.execute("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')")

        vconn.commit()
    finally:
        vconn.close()
        cconn.close()

    return {
        **canon_stats,
        "member_tags_updated": member_tags_updated,
        "contacts_cleaned": contacts_cleaned,
        "group_members_cleaned": group_members_cleaned,
        "push_names_updated": push_names_updated,
        "push_names_cleaned": push_names_cleaned,
        "chats_cleaned": chats_cleaned,
        "messages_sender_names_cleaned": messages_sender_names_cleaned,
        "polls_updated": polls_updated,
        "reactions_updated": reactions_updated,
        "poll_texts_updated": poll_texts_updated,
    }


def _template_extra_payload(tpl: dict[str, Any]) -> dict[str, Any] | None:
    """Build extra_json['template'] without duplicating body (SSOT lives in messages.text)."""
    payload: dict[str, Any] = {}
    if tpl.get("title"):
        payload["title"] = tpl["title"]
    if tpl.get("footer"):
        payload["footer"] = tpl["footer"]
    if tpl.get("buttons"):
        payload["buttons"] = tpl["buttons"]
    return payload or None


def backfill_template_messages(vault_dir: Path, chat_db_path: Path) -> dict[str, int]:
    """Backfill template/interactive messages (msg_type 19, 23, 30) from ChatStorage.sqlite.

    Populates messages.text when NULL/empty, merges extra_json['template'] without
    duplicating body or clobbering existing keys (e.g. reactions), and relies on the
    messages_au trigger to keep messages_fts in sync. Safe to run repeatedly.
    """
    init_vault_db(vault_dir)
    cconn = sqlite3.connect(f"file:{chat_db_path}?mode=ro", uri=True)
    cconn.row_factory = sqlite3.Row
    vconn = connect_vault(vault_dir)

    scanned = 0
    matched = 0
    updated = 0
    texts_updated = 0
    templates_updated = 0

    try:
        tables = {
            r[0]
            for r in cconn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        msg_cols = _table_columns(cconn, "ZWAMESSAGE") if "ZWAMESSAGE" in tables else set()
        media_cols = _table_columns(cconn, "ZWAMEDIAITEM") if "ZWAMEDIAITEM" in tables else set()
        has_template_src = (
            "ZWAMESSAGE" in tables
            and "ZWACHATSESSION" in tables
            and "ZWAMEDIAITEM" in tables
            and "ZMEDIAITEM" in msg_cols
            and "ZMETADATA" in media_cols
        )
        if not has_template_src:
            return {
                "scanned": 0,
                "matched": 0,
                "updated": 0,
                "texts_updated": 0,
                "templates_updated": 0,
            }

        for row in cconn.execute(
            """
            SELECT cs.ZCONTACTJID AS chat_jid,
                   m.ZSTANZAID AS stanza_id,
                   mi.ZMETADATA AS media_metadata
            FROM ZWAMESSAGE m
            JOIN ZWACHATSESSION cs ON cs.Z_PK = m.ZCHATSESSION
            JOIN ZWAMEDIAITEM mi ON mi.Z_PK = m.ZMEDIAITEM
            WHERE m.ZMESSAGETYPE IN (19, 23, 30)
              AND mi.ZMETADATA IS NOT NULL
              AND m.ZSTANZAID IS NOT NULL
              AND cs.ZCONTACTJID IS NOT NULL
            """
        ):
            scanned += 1
            tpl = extract_template_metadata(bytes(row["media_metadata"]))
            if tpl is None:
                continue

            vrow = vconn.execute(
                """
                SELECT id, text, extra_json
                FROM messages
                WHERE chat_jid = ? AND stanza_id = ? AND msg_type IN (19, 23, 30)
                """,
                (str(row["chat_jid"]), str(row["stanza_id"])),
            ).fetchone()
            if not vrow:
                continue
            matched += 1

            extra_obj: dict[str, Any] = {}
            if vrow["extra_json"]:
                try:
                    parsed = json.loads(vrow["extra_json"])
                    if isinstance(parsed, dict):
                        extra_obj = parsed
                except json.JSONDecodeError:
                    extra_obj = {}

            tpl_extra = _template_extra_payload(tpl)
            need_template = bool(tpl_extra and extra_obj.get("template") != tpl_extra)
            if need_template:
                extra_obj["template"] = tpl_extra

            need_text = bool(tpl.get("body") and not (vrow["text"] or "").strip())
            if need_text and need_template:
                vconn.execute(
                    "UPDATE messages SET text = ?, extra_json = ? WHERE id = ?",
                    (tpl["body"], json.dumps(extra_obj, ensure_ascii=False), vrow["id"]),
                )
                updated += 1
                texts_updated += 1
                templates_updated += 1
            elif need_text:
                vconn.execute(
                    "UPDATE messages SET text = ? WHERE id = ?",
                    (tpl["body"], vrow["id"]),
                )
                updated += 1
                texts_updated += 1
            elif need_template:
                vconn.execute(
                    "UPDATE messages SET extra_json = ? WHERE id = ?",
                    (json.dumps(extra_obj, ensure_ascii=False), vrow["id"]),
                )
                updated += 1
                templates_updated += 1

        vconn.commit()
    finally:
        vconn.close()
        cconn.close()

    return {
        "scanned": scanned,
        "matched": matched,
        "updated": updated,
        "texts_updated": texts_updated,
        "templates_updated": templates_updated,
    }


def seed_from_existing_vault(source_vault_dir: Path, target_vault_dir: Path) -> dict[str, int]:
    """Copy extracted media blobs from an older vault into a rebuilt vault."""
    init_vault_db(target_vault_dir)
    sconn = connect_vault(source_vault_dir, readonly=True)
    vconn = connect_vault(target_vault_dir)
    files_copied = 0
    blobs_inserted = 0
    messages_updated = 0
    chat_avatars = 0
    contact_avatars = 0
    try:
        src_acct = get_vault_account_jid(sconn)
        dst_acct = get_vault_account_jid(vconn)
        if src_acct is not None and dst_acct is not None and src_acct != dst_acct:
            raise AccountMismatchError(
                f"Refusing to seed from vault belonging to {_format_phone_from_jid(src_acct) or src_acct} "
                f"into vault belonging to {_format_phone_from_jid(dst_acct) or dst_acct}.",
                vault_account_jid=dst_acct,
                backup_account_jid=src_acct,
            )

        available_shas: set[str] = {
            r[0] for r in vconn.execute("SELECT sha256 FROM media_blobs").fetchall()
        }
        target_media_root = target_vault_dir / "media"
        source_media_root = source_vault_dir / "media"
        for row in sconn.execute(
            "SELECT sha256, ext, mime, size, rel_disk_path, source_id FROM media_blobs"
        ):
            sha = str(row["sha256"])
            rel_disk = str(row["rel_disk_path"])
            src_file = source_media_root / rel_disk
            dst_file = target_media_root / rel_disk
            if not src_file.is_file() and not dst_file.is_file():
                continue
            if not dst_file.exists():
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                chmod_private(dst_file.parent, is_dir=True)
                shutil.copy2(src_file, dst_file)
                chmod_private(dst_file)
                files_copied += 1
            cur = vconn.execute(
                """
                INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO NOTHING
                """,
                (sha, row["ext"], row["mime"], row["size"], rel_disk, row["source_id"]),
            )
            blobs_inserted += cur.rowcount
            available_shas.add(sha)

        for row in sconn.execute(
            "SELECT chat_jid, stanza_id, media_sha256, media_size FROM messages WHERE media_sha256 IS NOT NULL"
        ):
            sha = str(row["media_sha256"])
            if sha not in available_shas:
                continue
            cur = vconn.execute(
                """
                UPDATE messages
                SET media_sha256 = ?, media_size = COALESCE(media_size, ?)
                WHERE chat_jid = ? AND stanza_id = ? AND media_sha256 IS NULL
                """,
                (sha, row["media_size"], row["chat_jid"], row["stanza_id"]),
            )
            messages_updated += cur.rowcount

        for row in sconn.execute(
            "SELECT chat_jid, avatar_sha256 FROM chats WHERE avatar_sha256 IS NOT NULL"
        ):
            sha = str(row["avatar_sha256"])
            if sha not in available_shas:
                continue
            cur = vconn.execute(
                "UPDATE chats SET avatar_sha256 = ? WHERE chat_jid = ? AND avatar_sha256 IS NULL",
                (sha, row["chat_jid"]),
            )
            chat_avatars += cur.rowcount

        for row in sconn.execute(
            "SELECT jid, avatar_sha256 FROM contacts WHERE avatar_sha256 IS NOT NULL"
        ):
            sha = str(row["avatar_sha256"])
            if sha not in available_shas:
                continue
            cur = vconn.execute(
                "UPDATE contacts SET avatar_sha256 = ? WHERE jid = ? AND avatar_sha256 IS NULL",
                (sha, row["jid"]),
            )
            contact_avatars += cur.rowcount

        recompute_chat_stats(vconn)
        vconn.commit()
    finally:
        sconn.close()
        vconn.close()

    return {
        "blobs": blobs_inserted,
        "files_copied": files_copied,
        "messages": messages_updated,
        "chat_avatars": chat_avatars,
        "contact_avatars": contact_avatars,
    }


_BATCH_MAX_FILES = 200
_BATCH_MAX_BYTES = 128 * 1024 * 1024
_COMMIT_MAX_FILES = 50
_COMMIT_MAX_BYTES = 25 * 1024 * 1024
_COMMIT_MAX_SECS = 2.0


def _write_backup_stream(
    src: BinaryIO,
    dst: Any,
    *,
    is_enc: bool,
    file_blob: bytes,
    expected_size: int | None,
    class_keys: dict[int, bytes] | None,
    magic_prefix: bytes | None = None,
) -> None:
    """Decrypt or copy a single backup file stream into ``dst``."""
    if is_enc:
        enc_key = parse_mbfile(file_blob)["encryption_key"]
        if not enc_key:
            raise ValueError("Missing EncryptionKey in manifest blob")
        assert class_keys is not None
        file_key = unwrap_file_key(enc_key, class_keys)
        decrypt_stream(
            src,
            dst,
            key=file_key,
            expected_size=expected_size,
            magic_prefix=magic_prefix,
        )
    else:
        while True:
            chunk = src.read(4 * 1024 * 1024)
            if not chunk:
                break
            dst.write(chunk)


def _chunk_import_items(
    items: list[dict[str, Any]],
    max_files: int = _BATCH_MAX_FILES,
    max_bytes: int = _BATCH_MAX_BYTES,
) -> list[list[dict[str, Any]]]:
    """Group media items into transport batches capped by file count and byte size."""
    batches: list[list[dict[str, Any]]] = []
    cur: list[dict[str, Any]] = []
    cur_bytes = 0
    for it in items:
        sz = int(it["size"] or 0)
        if cur and (len(cur) >= max_files or cur_bytes + sz > max_bytes):
            batches.append(cur)
            cur = []
            cur_bytes = 0
        cur.append(it)
        cur_bytes += sz
    if cur:
        batches.append(cur)
    return batches


def ingest_from_backup_uri(
    vault_dir: Path,
    source_uri: str,
    password: str | None = None,
    label: str | None = None,
    auto_import_media: bool = False,
    importer: "ImportManager | None" = None,
    *,
    overlay_dir: Path | None = None,
    save_snapshot: bool = True,
) -> dict[str, Any]:
    """Open an iOS backup (local or ssh://), decrypt metadata DBs in RAM/temp, and ingest."""
    class_keys: dict[int, bytes] | None = None
    try:
        with open_transport(source_uri) as transport:
            try:
                manifest_bytes = transport.fetch_bytes("Manifest.plist")
            except RuntimeError as exc:
                raise FileNotFoundError(f"Manifest.plist not found at {source_uri}: {exc}") from exc
            if not manifest_bytes:
                raise ValueError("Manifest.plist is empty.")
            manifest = plistlib.loads(manifest_bytes)
            if not isinstance(manifest, dict):
                raise ValueError("Invalid Manifest.plist format.")

            info: dict[str, Any] = {}
            try:
                info_bytes = transport.fetch_bytes("Info.plist")
                loaded_info = plistlib.loads(info_bytes)
                if isinstance(loaded_info, dict):
                    info = loaded_info
            except Exception:
                info = {}

            raw_dev = info.get("Device Name")
            device_name = str(raw_dev).strip() if raw_dev else None
            snapshot_date: str | None = format_backup_timestamp(info.get("Last Backup Date"))
            lockdown = manifest.get("Lockdown")
            raw_udid = info.get("Unique Identifier") or (
                lockdown.get("UniqueDeviceID") if isinstance(lockdown, dict) else None
            )
            udid = str(raw_udid).strip() if raw_udid else None

            if udid and snapshot_date:
                source_id = f"{udid[:12].lower()}-{snapshot_date}"
            else:
                source_id = f"src-{hashlib.sha256(source_uri.encode('utf-8')).hexdigest()[:10]}"

            clean_label = label.strip() if label else ""
            if clean_label:
                final_label = clean_label
            elif device_name and snapshot_date:
                final_label = f"{device_name} ({snapshot_date})"
            elif device_name:
                final_label = device_name
            else:
                final_label = Path(source_uri.rstrip("/")).name or "iPhone Backup"

            is_enc = bool(manifest.get("IsEncrypted"))
            if is_enc:
                if not password:
                    raise ValueError("Backup password is required for encrypted backups.")
                bag_blob = manifest.get("BackupKeyBag")
                if not bag_blob:
                    raise ValueError("Encrypted backup is missing BackupKeyBag in Manifest.plist.")
                bag = KeyBag.parse(bag_blob)
                try:
                    class_keys = bag.unlock(password)
                finally:
                    del password
            else:
                del password

            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_root = Path(tmpdir)
                chmod_private(tmp_root, is_dir=True)

                manifest_plist_path = tmp_root / "Manifest.plist"
                manifest_plist_path.write_bytes(manifest_bytes)
                chmod_private(manifest_plist_path)

                manifest_db_path = tmp_root / "Manifest.db"
                with manifest_db_path.open("wb") as m_out:
                    chmod_private(manifest_db_path)
                    try:
                        stream_ctx = transport.open_stream("Manifest.db")
                    except RuntimeError as exc:
                        raise FileNotFoundError(f"Manifest.db not found at {source_uri}: {exc}") from exc
                    with stream_ctx as m_src:
                        if is_enc:
                            mkey_raw = manifest.get("ManifestKey")
                            if not mkey_raw:
                                raise ValueError("Encrypted backup is missing ManifestKey in Manifest.plist.")
                            assert class_keys is not None
                            mkey = unwrap_file_key(mkey_raw, class_keys)
                            decrypt_stream(
                                m_src,
                                m_out,
                                key=mkey,
                                strip_pkcs7=True,
                                magic_prefix=SQLITE_MAGIC,
                            )
                        else:
                            shutil.copyfileobj(m_src, m_out, 4 * 1024 * 1024)

                wanted_specs = (
                    ("chat", WA_SHARED_DOMAIN, "ChatStorage.sqlite", "ChatStorage.sqlite", True),
                    ("contacts", WA_SHARED_DOMAIN, "ContactsV2.sqlite", "ContactsV2.sqlite", True),
                    ("lid", WA_SHARED_DOMAIN, LID_REL_PATH, "LID.sqlite", True),
                    ("ext_chat", WA_SHARED_DOMAIN, EXT_CHAT_REL_PATH, "ExtChatDatabase.sqlite", True),
                    ("addressbook", HOME_DOMAIN, ADDRESSBOOK_REL_PATH, "AddressBook.sqlitedb", True),
                    ("shared_plist", WA_SHARED_DOMAIN, WA_SHARED_PLIST_REL, "WhatsApp.shared.plist", False),
                )
                found_by_bpath: dict[str, tuple[str, str, int, bytes, bool]] = {}
                mconn = sqlite3.connect(f"file:{manifest_db_path}?mode=ro", uri=True)
                try:
                    for key_name, domain, rel_path, out_name, is_sqlite in wanted_specs:
                        row = mconn.execute(
                            "SELECT fileID, file FROM Files "
                            "WHERE domain = ? AND relativePath = ? AND flags = 1 LIMIT 1",
                            (domain, rel_path),
                        ).fetchone()
                        if row:
                            fid, fblob = str(row[0]), bytes(row[1])
                            size = int(parse_mbfile(fblob)["size"])
                            found_by_bpath[_backup_rel_path(fid)] = (
                                key_name,
                                out_name,
                                size,
                                fblob,
                                is_sqlite,
                            )
                finally:
                    mconn.close()

                if not any(v[0] == "chat" for v in found_by_bpath.values()):
                    raise FileNotFoundError("ChatStorage.sqlite not found in backup Manifest.db.")

                extracted: dict[str, Path] = {}
                for b_rel, src, err in transport.iter_files(list(found_by_bpath.keys())):
                    key_name, out_name, size, fblob, is_sqlite = found_by_bpath[b_rel]
                    if err is not None or src is None:
                        if key_name == "chat":
                            raise FileNotFoundError(f"ChatStorage.sqlite missing from backup: {err or 'unavailable'}")
                        continue
                    out_path = tmp_root / out_name
                    with out_path.open("wb") as out_fh:
                        chmod_private(out_path)
                        _write_backup_stream(
                            src,
                            out_fh,
                            is_enc=is_enc,
                            file_blob=fblob,
                            expected_size=size,
                            class_keys=class_keys,
                            magic_prefix=SQLITE_MAGIC if is_sqlite else None,
                        )
                    extracted[key_name] = out_path

                if "chat" not in extracted:
                    raise FileNotFoundError("ChatStorage.sqlite could not be extracted from backup.")

                stats = ingest_from_decrypted_files(
                    vault_dir=vault_dir,
                    source_id=source_id,
                    label=final_label,
                    source_uri=source_uri,
                    chat_db_path=extracted["chat"],
                    manifest_db_path=manifest_db_path,
                    manifest_plist_path=manifest_plist_path,
                    contacts_db_path=extracted.get("contacts"),
                    addressbook_db_path=extracted.get("addressbook"),
                    lid_db_path=extracted.get("lid"),
                    ext_chat_db_path=extracted.get("ext_chat"),
                    device_name=device_name,
                    device_udid=udid,
                    snapshot_date=snapshot_date,
                    shared_plist_path=extracted.get("shared_plist"),
                    overlay_dir=overlay_dir,
                )

                snap_meta: dict[str, Any] | None = None
                if save_snapshot:
                    snap_meta = save_reparse_snapshot(
                        vault_dir,
                        source_id=source_id,
                        label=final_label,
                        source_uri=_normalize_watch_uri(source_uri),
                        device_name=device_name,
                        device_udid=udid,
                        snapshot_date=snapshot_date,
                        manifest_db_path=manifest_db_path,
                        manifest_plist_path=manifest_plist_path,
                        chat_db_path=extracted["chat"],
                        contacts_db_path=extracted.get("contacts"),
                        addressbook_db_path=extracted.get("addressbook"),
                        lid_db_path=extracted.get("lid"),
                        ext_chat_db_path=extracted.get("ext_chat"),
                        shared_plist_path=extracted.get("shared_plist"),
                        wa_shared_domain=WA_SHARED_DOMAIN,
                        home_domain=HOME_DOMAIN,
                        addressbook_rel_path=ADDRESSBOOK_REL_PATH,
                    )

        res: dict[str, Any] = {
            "source_id": source_id,
            "label": final_label,
            "device_name": device_name,
            "device_udid": udid,
            "snapshot_date": snapshot_date,
            "stats": stats,
        }
        if snap_meta is not None:
            res["snapshot"] = snap_meta
        if auto_import_media and importer is not None:
            keys_to_pass = class_keys
            job_res = importer.start(
                source_id=source_id,
                scope="all",
                pre_unlocked_keys=keys_to_pass,
            )
            class_keys = None
            res["import_job"] = job_res
        return res
    finally:
        if class_keys is not None:
            class_keys.clear()


def reparse_from_snapshot(
    vault_dir: Path,
    snapshot_id: str | None = None,
    *,
    reparse_all: bool = False,
    overlay_dir: Path | None = None,
) -> dict[str, Any]:
    """Restore archived snapshot(s) into temp dir and re-run ingest_from_decrypted_files."""
    if not reparse_all and not snapshot_id:
        raise ValueError("Either snapshot_id or reparse_all=True must be provided.")
    if reparse_all and snapshot_id:
        raise ValueError("Specify either snapshot_id or reparse_all=True, not both.")

    snapshots = list_reparse_snapshots(vault_dir)
    if reparse_all:
        targets = sorted(
            snapshots,
            key=lambda s: (s.get("snapshot_date") or "", s.get("created_at") or ""),
        )
    else:
        assert snapshot_id is not None
        by_id = {s["snapshot_id"]: s for s in snapshots}
        if snapshot_id not in by_id:
            raise FileNotFoundError(f"Snapshot not found: {snapshot_id}")
        targets = [by_id[snapshot_id]]

    results: list[dict[str, Any]] = []
    for snap in targets:
        sid = snap["snapshot_id"]
        src_uri = str(snap.get("source_uri") or f"snapshot://{sid}")
        lbl = str(snap.get("label") or snap["source_id"])
        with tempfile.TemporaryDirectory() as tmpdir:
            restored = restore_reparse_snapshot(vault_dir, sid, Path(tmpdir))
            manifest_db = restored.get("manifest_db")
            manifest_plist = restored.get("manifest_plist")
            source_type: str | None = None
            if manifest_db is not None and manifest_plist is None:
                source_type = "ssh_ios_backup" if src_uri.startswith("ssh://") else "local_ios_backup"
            stats = ingest_from_decrypted_files(
                vault_dir=vault_dir,
                source_id=str(snap["source_id"]),
                label=lbl,
                source_uri=src_uri,
                chat_db_path=restored["chat"],
                manifest_db_path=manifest_db,
                manifest_plist_path=manifest_plist,
                contacts_db_path=restored.get("contacts"),
                addressbook_db_path=restored.get("addressbook"),
                lid_db_path=restored.get("lid"),
                ext_chat_db_path=restored.get("ext_chat"),
                device_name=snap.get("device_name"),
                device_udid=snap.get("device_udid"),
                snapshot_date=snap.get("snapshot_date"),
                shared_plist_path=restored.get("shared_plist"),
                source_type=source_type,
                overlay_dir=overlay_dir,
            )
            results.append(
                {
                    "snapshot_id": sid,
                    "source_id": snap["source_id"],
                    "stats": stats,
                }
            )
    return {
        "reparse_all": reparse_all,
        "count": len(results),
        "results": results,
    }


class ImportManager:
    """One-time encrypted backup media importer.

    Passwords are used strictly inside start() to unwrap KeyBag class keys for a
    single import job, and those keys are cleared in the worker's finally block.
    """

    def __init__(
        self,
        vault_dir: Path,
        *,
        overlay_dir: Path | None = None,
        on_vault_changed: Callable[[str], None] | None = None,
    ) -> None:
        self.vault_dir = vault_dir
        self.overlay_dir = overlay_dir
        self._on_vault_changed = on_vault_changed
        self._lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._state: dict[str, Any] = {
            "running": False,
            "done_files": 0,
            "total_files": 0,
            "done_bytes": 0,
            "total_bytes": 0,
            "files_per_sec": 0.0,
            "bytes_per_sec": 0.0,
            "current_file": None,
            "errors": [],
            "message": "Idle",
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def cancel(self) -> None:
        self._cancel_event.set()

    def start(
        self,
        source_id: str,
        password: str | None = None,
        scope: str = "all",
        chat_jid: str | None = None,
        chat_jids: list[str] | None = None,
        pre_unlocked_keys: dict[int, bytes] | None = None,
    ) -> dict[str, Any]:
        class_keys: dict[int, bytes] | None = pre_unlocked_keys
        handed_to_thread = False
        try:
            if scope not in ("all", "chats", "chat"):
                raise ValueError(f"Invalid scope: {scope}")
            target_jids: list[str] = []
            if scope == "chat":
                if not chat_jid:
                    raise ValueError("chat_jid is required when scope='chat'.")
                target_jids = [chat_jid]
            elif scope == "chats":
                if not isinstance(chat_jids, list) or not chat_jids:
                    raise ValueError("chat_jids is required when scope='chats'.")
                target_jids = list(dict.fromkeys(str(j) for j in chat_jids if j))
                if not target_jids:
                    raise ValueError("chat_jids is required when scope='chats'.")

            with self._lock:
                if self._state["running"]:
                    raise RuntimeError("An import job is already running.")

            conn = connect_vault(self.vault_dir, readonly=True)
            try:
                src_row = conn.execute(
                    "SELECT source_id, uri, is_encrypted, manifest_plist FROM sources WHERE source_id = ?",
                    (source_id,),
                ).fetchone()
                if not src_row:
                    raise LookupError(f"Source '{source_id}' not found.")

                is_encrypted = bool(src_row["is_encrypted"])
                source_uri = str(src_row["uri"])
                manifest_blob = bytes(src_row["manifest_plist"]) if src_row["manifest_plist"] else None

                if is_encrypted and class_keys is None:
                    if not password:
                        raise ValueError("Backup password is required to decrypt this source.")
                    if not manifest_blob:
                        raise ValueError("Source is missing Manifest.plist.")
                    manifest = plistlib.loads(manifest_blob)
                    bag = KeyBag.parse(manifest["BackupKeyBag"])
                    try:
                        class_keys = bag.unlock(password)  # Raises WrongPasswordError on bad password.
                    finally:
                        del password
                else:
                    del password

                where = [
                    "m.media_sha256 IS NULL",
                    "m.media_rel_path IS NOT NULL",
                ]
                params: list[Any] = []
                if target_jids:
                    ph = ",".join("?" for _ in target_jids)
                    where.append(f"m.chat_jid IN ({ph})")
                    params.extend(target_jids)

                rows = conn.execute(
                    f"""
                    SELECT DISTINCT
                        bfi.source_id,
                        m.media_rel_path,
                        m.media_mime,
                        bfi.file_id,
                        bfi.size,
                        bfi.file_blob
                    FROM messages m
                    JOIN chats c ON c.chat_jid = m.chat_jid
                    JOIN backup_file_index bfi
                        ON bfi.source_id = ?
                       AND bfi.domain = ?
                       AND bfi.relative_path = m.media_rel_path
                    WHERE {' AND '.join(where)}
                    ORDER BY bfi.size ASC
                    """,
                    (source_id, WA_SHARED_DOMAIN, *params),
                ).fetchall()

                affected_jids = [
                    r[0]
                    for r in conn.execute(
                        f"""
                        SELECT DISTINCT m.chat_jid
                        FROM messages m
                        JOIN chats c ON c.chat_jid = m.chat_jid
                        JOIN backup_file_index bfi
                            ON bfi.source_id = ?
                           AND bfi.domain = ?
                           AND bfi.relative_path = m.media_rel_path
                        WHERE {' AND '.join(where)}
                        """,
                        (source_id, WA_SHARED_DOMAIN, *params),
                    ).fetchall()
                ]

                # Also include pending chat & member avatars for the selected scope.
                av_where_chat = ["c.avatar_sha256 IS NULL", "c.avatar_rel_path IS NOT NULL"]
                av_params_chat: list[Any] = [source_id, WA_SHARED_DOMAIN]
                if target_jids:
                    ph = ",".join("?" for _ in target_jids)
                    av_where_chat.append(f"c.chat_jid IN ({ph})")
                    av_params_chat.extend(target_jids)

                avatar_rows = conn.execute(
                    f"""
                    SELECT DISTINCT
                        bfi.source_id,
                        c.avatar_rel_path AS media_rel_path,
                        'image/jpeg' AS media_mime,
                        bfi.file_id,
                        bfi.size,
                        bfi.file_blob,
                        1 AS is_avatar
                    FROM chats c
                    JOIN backup_file_index bfi
                        ON bfi.source_id = ?
                       AND bfi.domain = ?
                       AND bfi.relative_path = c.avatar_rel_path
                    WHERE {' AND '.join(av_where_chat)}
                    """,
                    av_params_chat,
                ).fetchall()

                seen_rels = {r["media_rel_path"] for r in rows}
                items = [dict(r) for r in rows]
                for ar in avatar_rows:
                    if ar["media_rel_path"] not in seen_rels:
                        seen_rels.add(ar["media_rel_path"])
                        items.append(dict(ar))
            finally:
                conn.close()

            if not items:
                return {
                    "started": False,
                    "message": "All media for this selection is already imported.",
                    "total_files": 0,
                    "total_bytes": 0,
                }

            total_bytes = sum(int(it["size"] or 0) for it in items)
            self._cancel_event.clear()
            with self._lock:
                self._state = {
                    "running": True,
                    "done_files": 0,
                    "total_files": len(items),
                    "done_bytes": 0,
                    "total_bytes": total_bytes,
                    "files_per_sec": 0.0,
                    "bytes_per_sec": 0.0,
                    "current_file": None,
                    "errors": [],
                    "message": f"Importing {len(items):,} media files...",
                }

            self._thread = threading.Thread(
                target=self._run,
                args=(source_id, source_uri, is_encrypted, class_keys, items, affected_jids),
                daemon=True,
            )
            self._thread.start()
            handed_to_thread = True
            return {
                "started": True,
                "total_files": len(items),
                "total_bytes": total_bytes,
            }
        finally:
            if not handed_to_thread and class_keys is not None:
                class_keys.clear()

    def _enrich_from_backup(
        self,
        vconn: sqlite3.Connection,
        transport: Any,
        source_id: str,
        is_enc: bool,
        class_keys: dict[int, bytes] | None,
    ) -> None:
        targets = (
            (WA_SHARED_DOMAIN, LID_REL_PATH, "LID.sqlite"),
            (HOME_DOMAIN, ADDRESSBOOK_REL_PATH, "AddressBook.sqlitedb"),
        )
        rows: dict[str, tuple[str, int, bytes]] = {}
        for domain, rel_path, out_name in targets:
            row = vconn.execute(
                "SELECT file_id, size, file_blob FROM backup_file_index "
                "WHERE source_id = ? AND domain = ? AND relative_path = ?",
                (source_id, domain, rel_path),
            ).fetchone()
            if row:
                rows[out_name] = (str(row["file_id"]), int(row["size"] or 0), bytes(row["file_blob"]))
        if not rows:
            return

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            chmod_private(tmp_root, is_dir=True)
            extracted: dict[str, Path] = {}
            by_bpath = {_backup_rel_path(fid): (out_name, size, fblob) for out_name, (fid, size, fblob) in rows.items()}
            for b_rel, src, err in transport.iter_files(list(by_bpath.keys()), cancel_event=self._cancel_event):
                out_name, size, fblob = by_bpath[b_rel]
                if err is not None or src is None:
                    raise FileNotFoundError(f"Failed to extract {out_name}: {err or 'missing'}")
                out_path = tmp_root / out_name
                with out_path.open("wb") as out_fh:
                    chmod_private(out_path)
                    _write_backup_stream(
                        src,
                        out_fh,
                        is_enc=is_enc,
                        file_blob=fblob,
                        expected_size=size,
                        class_keys=class_keys,
                    )
                extracted[out_name] = out_path

            apply_contact_enrichment(
                vconn,
                lid_db_path=extracted.get("LID.sqlite"),
                addressbook_db_path=extracted.get("AddressBook.sqlitedb"),
            )

    def _run(
        self,
        source_id: str,
        uri: str,
        is_enc: bool,
        class_keys: dict[int, bytes] | None,
        items: list[dict[str, Any]],
        affected_jids: list[str],
    ) -> None:
        media_root = self.vault_dir / "media"
        media_root.mkdir(parents=True, exist_ok=True)
        chmod_private(media_root, is_dir=True)

        touched_chats: set[str] = set(affected_jids)
        done_files = 0
        done_bytes = 0
        errors: list[str] = []
        start_t = time.monotonic()
        last_commit_t = start_t
        since_commit_files = 0
        since_commit_bytes = 0
        fatal_error = False

        try:
            with open_transport(uri) as transport:
                vconn = connect_vault(self.vault_dir)
                try:
                    # Enrich contact names first so names appear immediately while media imports.
                    try:
                        self._enrich_from_backup(vconn, transport, source_id, is_enc, class_keys)
                        vconn.commit()
                    except Exception as exc:
                        errors.append(f"contact enrichment: {exc}")

                    for batch in _chunk_import_items(items):
                        if self._cancel_event.is_set():
                            break
                        rel_by_backup_path = {_backup_rel_path(it["file_id"]): it for it in batch}
                        for b_rel, src, stream_err in transport.iter_files(
                            list(rel_by_backup_path.keys()),
                            cancel_event=self._cancel_event,
                        ):
                            if self._cancel_event.is_set():
                                break
                            it = rel_by_backup_path[b_rel]
                            rel = it["media_rel_path"]
                            size = int(it["size"] or 0)
                            with self._lock:
                                self._state["current_file"] = Path(rel).name
                            tmp_path = media_root / f".tmp_{os.getpid()}_{done_files}"
                            try:
                                if stream_err is not None or src is None:
                                    raise OSError(stream_err or "Missing backup file stream")

                                hasher = hashlib.sha256()

                                class _HashingWriter:
                                    def __init__(self, fh):
                                        self._fh = fh

                                    def write(self, data: bytes) -> int:
                                        hasher.update(data)
                                        return self._fh.write(data)

                                with tmp_path.open("wb") as raw_out:
                                    chmod_private(tmp_path)
                                    writer = _HashingWriter(raw_out)
                                    _write_backup_stream(
                                        src,
                                        writer,
                                        is_enc=is_enc,
                                        file_blob=it["file_blob"],
                                        expected_size=size,
                                        class_keys=class_keys,
                                    )

                                sha = hasher.hexdigest()
                                ext = Path(rel).suffix.lower() or ".bin"
                                shard_dir = media_root / sha[:2]
                                shard_dir.mkdir(parents=True, exist_ok=True)
                                chmod_private(shard_dir, is_dir=True)
                                rel_disk = f"{sha[:2]}/{sha}{ext}"
                                final_path = media_root / rel_disk
                                if final_path.exists():
                                    tmp_path.unlink(missing_ok=True)
                                else:
                                    os.replace(tmp_path, final_path)
                                    chmod_private(final_path)

                                mime = it["media_mime"] or _guess_mime(rel, None, 0)
                                actual_size = final_path.stat().st_size
                                vconn.execute(
                                    """
                                    INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id)
                                    VALUES (?, ?, ?, ?, ?, ?)
                                    ON CONFLICT(sha256) DO NOTHING
                                    """,
                                    (sha, ext, mime, actual_size, rel_disk, source_id),
                                )
                                vconn.execute(
                                    """
                                    UPDATE messages
                                    SET media_sha256 = ?, media_size = COALESCE(media_size, ?)
                                    WHERE media_rel_path = ? AND media_sha256 IS NULL
                                    """,
                                    (sha, actual_size, rel),
                                )
                                if rel.startswith("Media/Profile/"):
                                    vconn.execute(
                                        "UPDATE chats SET avatar_sha256 = ? WHERE avatar_rel_path = ?",
                                        (sha, rel),
                                    )
                                    vconn.execute(
                                        "UPDATE contacts SET avatar_sha256 = ? WHERE avatar_rel_path = ?",
                                        (sha, rel),
                                    )
                                done_files += 1
                                done_bytes += size
                                since_commit_files += 1
                                since_commit_bytes += size
                                now = time.monotonic()
                                if done_files % 500 == 0:
                                    recompute_chat_stats(vconn, list(touched_chats))
                                    vconn.commit()
                                    last_commit_t = now
                                    since_commit_files = 0
                                    since_commit_bytes = 0
                                elif (
                                    since_commit_files >= _COMMIT_MAX_FILES
                                    or since_commit_bytes >= _COMMIT_MAX_BYTES
                                    or (now - last_commit_t) >= _COMMIT_MAX_SECS
                                ):
                                    vconn.commit()
                                    last_commit_t = now
                                    since_commit_files = 0
                                    since_commit_bytes = 0
                            except Exception as exc:
                                tmp_path.unlink(missing_ok=True)
                                errors.append(f"{Path(rel).name}: {exc}")
                            finally:
                                elapsed = max(1e-6, time.monotonic() - start_t)
                                with self._lock:
                                    self._state["done_files"] = done_files
                                    self._state["done_bytes"] = done_bytes
                                    self._state["files_per_sec"] = round(done_files / elapsed, 2)
                                    self._state["bytes_per_sec"] = round(done_bytes / elapsed, 1)
                                    self._state["errors"] = errors[-20:]

                    if since_commit_files > 0:
                        vconn.commit()

                    recompute_chat_stats(vconn, list(touched_chats))
                    vconn.commit()
                finally:
                    vconn.close()
            try:
                trim_caught_up_overlay(self.vault_dir, overlay_dir=self.overlay_dir)
            except Exception as exc:
                errors.append(f"overlay trim: {exc}")
        except Exception as exc:
            fatal_error = True
            errors.append(str(exc))
        finally:
            if class_keys is not None:
                class_keys.clear()
            cancelled = self._cancel_event.is_set()
            status_msg = (
                "Cancelled"
                if cancelled
                else f"Done: {done_files:,} imported"
                + (f", {len(errors)} error(s)" if errors else "")
            )
            with self._lock:
                self._state["running"] = False
                self._state["current_file"] = None
                self._state["errors"] = errors[-20:]
                self._state["message"] = status_msg
            if not fatal_error and not cancelled and self._on_vault_changed is not None:
                self._on_vault_changed("import")


def _normalize_watch_uri(uri: str) -> str:
    if uri.startswith("ssh://"):
        return uri.rstrip("/")
    try:
        return str(Path(uri).expanduser().resolve())
    except OSError:
        return uri.rstrip("/")


def _backup_fingerprint(
    device_udid: str | None,
    snapshot_date: str | None,
    norm_uri: str,
) -> str:
    return (
        f"{device_udid}:{snapshot_date}"
        if (device_udid and snapshot_date)
        else f"{norm_uri}:{snapshot_date or ''}"
    )


def _parse_iso_to_backup_ts(raw_val: Any) -> str | None:
    if not raw_val:
        return None
    if isinstance(raw_val, dt.datetime):
        return format_backup_timestamp(raw_val)
    s = str(raw_val).strip()
    if not s:
        return None
    try:
        iso_norm = f"{s[:-1]}+00:00" if s.endswith("Z") else s
        return format_backup_timestamp(dt.datetime.fromisoformat(iso_norm))
    except ValueError:
        return format_backup_timestamp(s)


def _classify_snapshot_state(raw_state: Any, raw_date: Any = None) -> dict[str, Any]:
    state = raw_state.strip() if isinstance(raw_state, str) else ""
    if state and state.lower() != "finished":
        return {
            "in_progress": True,
            "snapshot_state": state,
            "in_progress_date": _parse_iso_to_backup_ts(raw_date),
        }
    return {
        "in_progress": False,
        "snapshot_state": state or None,
        "in_progress_date": None,
    }


def _extract_status_fields(status_bytes: bytes | None) -> dict[str, Any]:
    if not status_bytes:
        return _classify_snapshot_state(None, None)
    try:
        loaded = plistlib.loads(status_bytes)
    except Exception:
        return _classify_snapshot_state(None, None)
    if not isinstance(loaded, dict):
        return _classify_snapshot_state(None, None)
    return _classify_snapshot_state(loaded.get("SnapshotState"), loaded.get("Date"))


def _extract_backup_info_fields(
    manifest_bytes: bytes | None,
    info_bytes: bytes | None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "is_encrypted": None,
        "device_name": None,
        "device_udid": None,
        "snapshot_date": None,
    }
    manifest: dict[str, Any] = {}
    if manifest_bytes:
        try:
            loaded = plistlib.loads(manifest_bytes)
            if isinstance(loaded, dict):
                manifest = loaded
                meta["is_encrypted"] = bool(manifest.get("IsEncrypted"))
        except Exception:
            pass
    info: dict[str, Any] = {}
    if info_bytes:
        try:
            loaded_info = plistlib.loads(info_bytes)
            if isinstance(loaded_info, dict):
                info = loaded_info
        except Exception:
            pass
    raw_dev = info.get("Device Name")
    if raw_dev:
        meta["device_name"] = str(raw_dev).strip() or None
    lockdown = manifest.get("Lockdown")
    raw_udid = info.get("Unique Identifier") or (
        lockdown.get("UniqueDeviceID") if isinstance(lockdown, dict) else None
    )
    if raw_udid:
        meta["device_udid"] = str(raw_udid).strip() or None
    meta["snapshot_date"] = format_backup_timestamp(info.get("Last Backup Date"))
    return meta


def _inspect_local_backup_dir(bdir: Path) -> dict[str, Any]:
    meta = read_backup_metadata(bdir)
    out: dict[str, Any] = {
        "is_encrypted": meta.get("is_encrypted"),
        "device_name": meta.get("device_name"),
        "device_udid": None,
        "snapshot_date": meta.get("last_backup_date"),
        "in_progress": False,
        "snapshot_state": None,
        "in_progress_date": None,
        "error": meta.get("error"),
    }
    manifest_p = bdir / "Manifest.plist"
    info_p = bdir / "Info.plist"
    status_p = bdir / "Status.plist"
    try:
        m_bytes = manifest_p.read_bytes() if manifest_p.is_file() else None
        i_bytes = info_p.read_bytes() if info_p.is_file() else None
        s_bytes = status_p.read_bytes() if status_p.is_file() else None
        parsed = _extract_backup_info_fields(m_bytes, i_bytes)
        for k in ("is_encrypted", "device_name", "device_udid", "snapshot_date"):
            if parsed.get(k) is not None and out.get(k) is None:
                out[k] = parsed[k]
        out.update(_extract_status_fields(s_bytes))
    except PermissionError:
        out["error"] = "Permission denied"
    except Exception as exc:
        out["error"] = out.get("error") or str(exc)
    return out


_SSH_INSPECT_SCRIPT = (
    "import json,os,plistlib,sys\n"
    "d=sys.argv[1]\n"
    "out={'is_encrypted':None,'device_name':None,'device_udid':None,"
    "'snapshot_date_iso':None,'info_exists':False,'info_error':None,"
    "'snapshot_state':None,'status_date_iso':None,'manifest_error':None}\n"
    "def iso(v):\n"
    " return v.isoformat() if hasattr(v,'isoformat') else (str(v) if v else None)\n"
    "mp=os.path.join(d,'Manifest.plist')\n"
    "m={}\n"
    "try:\n"
    " with open(mp,'rb') as f: m=plistlib.load(f)\n"
    " if not isinstance(m,dict): raise ValueError('Manifest.plist is not a dict')\n"
    " out['is_encrypted']=bool(m.get('IsEncrypted'))\n"
    "except Exception as e:\n"
    " out['manifest_error']=str(e)\n"
    " print(json.dumps(out)); sys.exit(0)\n"
    "ld=m.get('Lockdown')\n"
    "ld_udid=ld.get('UniqueDeviceID') if isinstance(ld,dict) else None\n"
    "ip=os.path.join(d,'Info.plist')\n"
    "if os.path.exists(ip):\n"
    " out['info_exists']=True\n"
    " try:\n"
    "  with open(ip,'rb') as f: info=plistlib.load(f)\n"
    "  if not isinstance(info,dict): raise ValueError('Info.plist is not a dict')\n"
    "  dn=info.get('Device Name')\n"
    "  if dn: out['device_name']=str(dn).strip() or None\n"
    "  u=info.get('Unique Identifier') or ld_udid\n"
    "  if u: out['device_udid']=str(u).strip() or None\n"
    "  out['snapshot_date_iso']=iso(info.get('Last Backup Date'))\n"
    " except Exception as e:\n"
    "  out['info_error']=str(e)\n"
    "elif ld_udid:\n"
    " out['device_udid']=str(ld_udid).strip() or None\n"
    "sp=os.path.join(d,'Status.plist')\n"
    "if os.path.exists(sp):\n"
    " try:\n"
    "  with open(sp,'rb') as f: st=plistlib.load(f)\n"
    "  if isinstance(st,dict):\n"
    "   ss=st.get('SnapshotState')\n"
    "   out['snapshot_state']=ss.strip() if isinstance(ss,str) and ss.strip() else None\n"
    "   out['status_date_iso']=iso(st.get('Date'))\n"
    " except Exception:\n"
    "  pass\n"
    "print(json.dumps(out))\n"
)


def _inspect_ssh_backup_uri(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri)
    host = parsed.netloc
    remote_dir = unquote(parsed.path).rstrip("/")
    if not host or not remote_dir:
        return {"error": f"Invalid SSH backup URI: {uri!r}"}
    remote_cmd = f"python3 -c {shlex.quote(_SSH_INSPECT_SCRIPT)} {shlex.quote(remote_dir)}"
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", host, remote_cmd]
    try:
        res = subprocess.run(cmd, capture_output=True, timeout=15)
    except Exception as exc:
        return {"error": str(exc)}
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip() if res.stderr else ""
        return {"error": err or f"Unreachable ({res.returncode})"}
    if not res.stdout:
        return {"error": "Empty response from remote backup inspection"}
    try:
        data = json.loads(res.stdout.decode("utf-8", errors="replace"))
    except Exception as exc:
        return {"error": f"Invalid inspection response: {exc}"}
    if not isinstance(data, dict):
        return {"error": "Invalid inspection response format"}
    if data.get("manifest_error"):
        return {"error": str(data["manifest_error"])}
    if data.get("info_error"):
        return {"error": f"Info.plist error: {data['info_error']}"}

    status_fields = _classify_snapshot_state(data.get("snapshot_state"), data.get("status_date_iso"))
    return {
        "is_encrypted": data.get("is_encrypted"),
        "device_name": data.get("device_name"),
        "device_udid": data.get("device_udid"),
        "snapshot_date": _parse_iso_to_backup_ts(data.get("snapshot_date_iso")),
        **status_fields,
    }


def check_watched_backups(vault_dir: Path) -> dict[str, Any]:
    """Scan local MobileSync backups and watched paths, classifying status vs vault sources."""
    db_path = vault_dir / "vault.sqlite"
    sources_rows: list[dict[str, Any]] = []
    watch_rows: list[dict[str, Any]] = []

    if db_path.is_file():
        conn = connect_vault(vault_dir, readonly=True)
        try:
            sources_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT source_id, uri, device_udid, snapshot_date, backup_fingerprint, ingested_at FROM sources"
                ).fetchall()
            ]
            watch_rows = [
                dict(r)
                for r in conn.execute("SELECT uri, label FROM watch_paths").fetchall()
            ]
        except sqlite3.OperationalError:
            conn.close()
            init_vault_db(vault_dir)
            conn = connect_vault(vault_dir, readonly=True)
            sources_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT source_id, uri, device_udid, snapshot_date, backup_fingerprint, ingested_at FROM sources"
                ).fetchall()
            ]
            watch_rows = [
                dict(r)
                for r in conn.execute("SELECT uri, label FROM watch_paths").fetchall()
            ]
        finally:
            conn.close()

    candidates: dict[str, dict[str, Any]] = {}

    def _add_local_backup(bdir: Path, custom_label: str | None = None) -> None:
        norm = _normalize_watch_uri(str(bdir))
        if norm in candidates:
            if custom_label and not candidates[norm].get("label"):
                candidates[norm]["label"] = custom_label
            return
        meta = _inspect_local_backup_dir(bdir)
        dev_name = meta.get("device_name")
        snap_date = meta.get("snapshot_date")
        fallback_lbl = f"{dev_name} ({snap_date})" if (dev_name and snap_date) else (dev_name or bdir.name)
        candidates[norm] = {
            "uri": norm,
            "label": custom_label or fallback_lbl,
            "device_name": dev_name,
            "device_udid": meta.get("device_udid"),
            "snapshot_date": snap_date,
            "is_encrypted": meta.get("is_encrypted"),
            "in_progress": bool(meta.get("in_progress")),
            "snapshot_state": meta.get("snapshot_state"),
            "in_progress_date": meta.get("in_progress_date"),
            "error": meta.get("error"),
        }

    for item in discover_local_backups():
        p = Path(item["path"])
        has_manifest = (p / "Manifest.plist").is_file()
        if item.get("error") and not has_manifest:
            continue
        if not has_manifest and "is_encrypted" not in item:
            continue
        _add_local_backup(p)

    for wp in watch_rows:
        wp_uri = str(wp["uri"])
        wp_label = wp.get("label")
        if wp_uri.startswith("ssh://"):
            norm = _normalize_watch_uri(wp_uri)
            if norm in candidates:
                continue
            meta = _inspect_ssh_backup_uri(wp_uri)
            dev_name = meta.get("device_name")
            snap_date = meta.get("snapshot_date")
            fallback_lbl = f"{dev_name} ({snap_date})" if (dev_name and snap_date) else (dev_name or Path(norm).name)
            candidates[norm] = {
                "uri": norm,
                "label": wp_label or fallback_lbl,
                "device_name": dev_name,
                "device_udid": meta.get("device_udid"),
                "snapshot_date": snap_date,
                "is_encrypted": meta.get("is_encrypted"),
                "in_progress": bool(meta.get("in_progress")),
                "snapshot_state": meta.get("snapshot_state"),
                "in_progress_date": meta.get("in_progress_date"),
                "error": meta.get("error"),
            }
            continue

        p = Path(wp_uri).expanduser()
        if not p.exists() or not p.is_dir():
            norm = _normalize_watch_uri(wp_uri)
            if norm not in candidates:
                candidates[norm] = {
                    "uri": norm,
                    "label": wp_label or p.name,
                    "device_name": None,
                    "device_udid": None,
                    "snapshot_date": None,
                    "is_encrypted": None,
                    "error": "Path unavailable",
                }
            continue

        if (p / "Manifest.plist").is_file():
            _add_local_backup(p, custom_label=wp_label)
        else:
            try:
                children = sorted(p.iterdir(), key=lambda c: c.name.lower())
            except PermissionError:
                norm = _normalize_watch_uri(wp_uri)
                if norm not in candidates:
                    candidates[norm] = {
                        "uri": norm,
                        "label": wp_label or p.name,
                        "device_name": None,
                        "device_udid": None,
                        "snapshot_date": None,
                        "is_encrypted": None,
                        "error": "Permission denied",
                    }
                continue
            for child in children:
                if child.is_dir() and (child / "Manifest.plist").is_file():
                    _add_local_backup(child)

    norm_sources = [
        {
            "source_id": s["source_id"],
            "norm_uri": _normalize_watch_uri(str(s["uri"])),
            "device_udid": s.get("device_udid"),
            "snapshot_date": s.get("snapshot_date"),
            "backup_fingerprint": s.get("backup_fingerprint"),
        }
        for s in sources_rows
    ]

    backups: list[dict[str, Any]] = []
    unimported_count = 0
    for cand in candidates.values():
        err = cand.pop("error", None)
        in_progress = bool(cand.pop("in_progress", False))
        snapshot_state = cand.pop("snapshot_state", None)
        in_progress_date = cand.pop("in_progress_date", None)
        if err:
            entry = {**cand, "status": "offline", "source_id": None, "error": err}
            backups.append(entry)
            continue

        udid = cand.get("device_udid")
        snap_date = cand.get("snapshot_date")
        norm = cand["uri"]
        fp = _backup_fingerprint(udid, snap_date, norm)

        if in_progress:
            matched_sid = None
            for s in norm_sources:
                if (udid and s["device_udid"] == udid) or (s["norm_uri"] == norm):
                    matched_sid = s["source_id"]
                    break
            backups.append(
                {
                    **cand,
                    "status": "in_progress",
                    "source_id": matched_sid,
                    "in_progress": True,
                    "snapshot_state": snapshot_state,
                    "in_progress_date": in_progress_date,
                }
            )
            continue

        if not snap_date:
            missing_date_sid = None
            for s in norm_sources:
                if ((udid and s["device_udid"] == udid) or (s["norm_uri"] == norm)) and s["snapshot_date"]:
                    missing_date_sid = s["source_id"]
                    break
            if missing_date_sid is not None:
                backups.append(
                    {
                        **cand,
                        "status": "offline",
                        "source_id": missing_date_sid,
                        "error": "Backup timestamp missing in Info.plist",
                    }
                )
                continue

        matched_imported = None
        for s in norm_sources:
            if (
                (udid and snap_date and s["device_udid"] == udid and s["snapshot_date"] == snap_date)
                or (snap_date and s["norm_uri"] == norm and s["snapshot_date"] == snap_date)
                or (snap_date and fp and s["backup_fingerprint"] == fp)
                or (not snap_date and s["norm_uri"] == norm and not s["snapshot_date"])
            ):
                matched_imported = s["source_id"]
                break

        if matched_imported is not None:
            status = "imported"
            matched_sid = matched_imported
        else:
            matched_updated = None
            if snap_date:
                for s in norm_sources:
                    if (
                        (udid and s["device_udid"] == udid) or (s["norm_uri"] == norm)
                    ) and snap_date != s["snapshot_date"]:
                        matched_updated = s["source_id"]
                        break
            if matched_updated is not None:
                status = "updated_backup"
                matched_sid = matched_updated
                unimported_count += 1
            else:
                status = "new_backup"
                matched_sid = None
                unimported_count += 1

        backups.append({**cand, "status": status, "source_id": matched_sid})

    return {
        "backups": backups,
        "unimported_count": unimported_count,
        "checked_at": dt.datetime.now(tz=dt.timezone.utc).isoformat(),
    }
