#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Generate 100% synthetic demo WhatsApp vaults for screenshots and local testing."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import plistlib
import shutil
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

# Allow running directly as `python3 scripts/generate_demo_vault.py` without editable install.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from wa_vault.ingest import WA_SHARED_DOMAIN, recompute_chat_stats
from wa_vault.locations import LocationRegistry
from wa_vault.schema import connect_vault, init_vault_db


def _encode_png(width: int, height: int, rgb_rows: list[bytes]) -> bytes:
    """Encode an RGB8 PNG image using only stdlib zlib and struct."""

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + row for row in rgb_rows)
    idat = zlib.compress(raw, level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _render_sunset_mountain_png(width: int = 640, height: int = 400) -> bytes:
    """Render a crisp synthetic golden-hour mountain ridge landscape PNG."""
    rows: list[bytes] = []
    sun_x, sun_y = int(width * 0.72), int(height * 0.28)
    for y in range(height):
        ny = y / max(1, height - 1)
        row = bytearray(width * 3)
        for x in range(width):
            nx = x / max(1, width - 1)
            # Warm dusk sky gradient
            r = int(34 + 195 * (ny ** 1.35))
            g = int(48 + 110 * (ny ** 1.15))
            b = int(102 + 52 * (1.0 - ny))

            # Soft glowing sun disc
            dist = math.hypot(x - sun_x, y - sun_y)
            if dist < 95:
                glow = max(0.0, 1.0 - dist / 95.0)
                r = min(255, int(r + 120 * (glow ** 1.4)))
                g = min(255, int(g + 105 * (glow ** 1.4)))
                b = min(255, int(b + 55 * (glow ** 1.8)))
            if dist < 26:
                r, g, b = 255, 240, 198

            # Layered mountain ridges
            ridge_far = 0.50 + 0.08 * math.sin(nx * 6.5 + 0.6) + 0.04 * math.cos(nx * 14.0)
            ridge_mid = 0.63 + 0.07 * math.sin(nx * 5.2 + 2.1) + 0.03 * math.sin(nx * 17.0)
            ridge_near = 0.76 + 0.05 * math.cos(nx * 4.5 + 0.9) + 0.02 * math.sin(nx * 21.0)

            if ny >= ridge_near:
                r, g, b = 20, 29, 43
            elif ny >= ridge_mid:
                r, g, b = 40, 52, 74
            elif ny >= ridge_far:
                r, g, b = 74, 78, 108

            idx = x * 3
            row[idx] = max(0, min(255, r))
            row[idx + 1] = max(0, min(255, g))
            row[idx + 2] = max(0, min(255, b))
        rows.append(bytes(row))
    return _encode_png(width, height, rows)


def _render_coastal_trail_png(width: int = 640, height: int = 400) -> bytes:
    """Render a crisp synthetic coastal ridge & ocean horizon PNG."""
    rows: list[bytes] = []
    for y in range(height):
        ny = y / max(1, height - 1)
        row = bytearray(width * 3)
        for x in range(width):
            nx = x / max(1, width - 1)
            if ny < 0.48:
                # Clear morning sky
                t = ny / 0.48
                r = int(95 + 100 * t)
                g = int(165 + 65 * t)
                b = int(232 + 18 * t)
            else:
                # Deep ocean shimmer
                t = (ny - 0.48) / 0.52
                shimmer = 14.0 * math.sin(nx * 36.0 + ny * 45.0)
                r = int(22 + 18 * (1.0 - t) + shimmer * 0.4)
                g = int(98 + 40 * (1.0 - t) + shimmer * 0.6)
                b = int(146 + 44 * (1.0 - t) + shimmer * 0.7)

            # Foreground green coastal headland on the left
            headland = 0.44 + 0.36 * (nx ** 1.1) + 0.03 * math.sin(nx * 19.0)
            if nx < 0.68 and ny >= headland:
                shade = 1.0 - 0.25 * ((ny - headland) / max(0.05, 1.0 - headland))
                r = int(38 * shade)
                g = int(94 * shade)
                b = int(68 * shade)

            idx = x * 3
            row[idx] = max(0, min(255, r))
            row[idx + 1] = max(0, min(255, g))
            row[idx + 2] = max(0, min(255, b))
        rows.append(bytes(row))
    return _encode_png(width, height, rows)


def _render_minimal_pdf(title: str, lines: list[str]) -> bytes:
    """Create a minimal valid single-page PDF document using stdlib only."""
    safe_lines = [title, ""] + lines
    text_ops = ["BT", "/F1 14 Tf", "56 740 Td", "18 TL"]
    for idx, line in enumerate(safe_lines):
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        if idx == 0:
            text_ops.append(f"({escaped}) Tj")
        else:
            text_ops.append(f"T* ({escaped}) Tj")
    text_ops.append("ET")
    stream_bytes = ("\n".join(text_ops) + "\n").encode("latin-1", errors="replace")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"endstream\nendobj\n"
        ),
    ]

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


def _save_media_blob(
    vault_dir: Path,
    conn: Any,
    data: bytes,
    *,
    ext: str,
    mime: str,
    source_id: str,
) -> tuple[str, int]:
    """Write a media file into media/<sha[:2]>/<sha>.<ext> and register in media_blobs."""
    sha = hashlib.sha256(data).hexdigest()
    rel_disk_path = f"{sha[:2]}/{sha}.{ext}"
    out_file = vault_dir / "media" / rel_disk_path
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_bytes(data)
    conn.execute(
        """
        INSERT OR REPLACE INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (sha, ext, mime, len(data), rel_disk_path, source_id),
    )
    return sha, len(data)


def _add_backup_index(
    conn: Any,
    *,
    source_id: str,
    rel_path: str,
    size: int,
) -> None:
    """Register a synthetic file entry in backup_file_index for Storage Manager 3-bucket stats."""
    file_id = hashlib.sha1(f"{WA_SHARED_DOMAIN}-{rel_path}".encode("utf-8")).hexdigest()
    conn.execute(
        """
        INSERT OR REPLACE INTO backup_file_index
            (source_id, domain, relative_path, file_id, size, file_blob)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (source_id, WA_SHARED_DOMAIN, rel_path, file_id, size, b"demo-manifest-blob"),
    )


def _ts(iso_utc: str) -> float:
    return dt.datetime.fromisoformat(iso_utc.replace("Z", "+00:00")).timestamp()


def _insert_message(
    conn: Any,
    *,
    chat_jid: str,
    stanza_id: str,
    sent_iso: str,
    is_from_me: int,
    sender_jid: str | None,
    sender_name: str | None,
    msg_type: int = 0,
    text: str | None = None,
    caption: str | None = None,
    quoted_stanza_id: str | None = None,
    quoted_sender_jid: str | None = None,
    quoted_preview: str | None = None,
    link_title: str | None = None,
    link_summary: str | None = None,
    media_rel_path: str | None = None,
    media_sha256: str | None = None,
    media_mime: str | None = None,
    media_filename: str | None = None,
    media_size: int | None = None,
    is_starred: int = 0,
    source_id: str,
    extra: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO messages (
            chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name,
            msg_type, group_event_type, text, caption,
            quoted_stanza_id, quoted_sender_jid, quoted_preview,
            link_title, link_summary,
            media_rel_path, media_sha256, media_mime, media_filename,
            media_duration_s, media_size, is_starred, source_id, extra_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)
        """,
        (
            chat_jid,
            stanza_id,
            _ts(sent_iso),
            is_from_me,
            sender_jid,
            sender_name,
            msg_type,
            text,
            caption,
            quoted_stanza_id,
            quoted_sender_jid,
            quoted_preview,
            link_title,
            link_summary,
            media_rel_path,
            media_sha256,
            media_mime,
            media_filename,
            media_size,
            is_starred,
            source_id,
            json.dumps(extra, ensure_ascii=False) if extra else None,
        ),
    )


def _populate_personal_vault(vault_dir: Path) -> None:
    init_vault_db(vault_dir)
    conn = connect_vault(vault_dir)
    try:
        account_jid = "15550100100@s.whatsapp.net"
        source_id = "demo-ios-2026-12-25"
        manifest_plist = plistlib.dumps(
            {
                "Device Name": "Demo iPhone 16 Pro",
                "Product Type": "iPhone17,1",
                "Unique Identifier": "00000000-0000000000000001",
                "IsEncrypted": True,
            },
            fmt=plistlib.FMT_BINARY,
        )
        conn.execute(
            """
            INSERT INTO sources (
                source_id, label, source_type, uri, is_encrypted, device_name,
                device_udid, snapshot_date, backup_fingerprint, account_jid,
                manifest_plist, ingested_at
            )
            VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                source_id,
                "Demo iPhone 16 Pro",
                "local_ios_backup",
                "/Demo/Backups/Demo-iPhone-16-Pro",
                "Demo iPhone 16 Pro",
                "00000000-0000000000000001",
                "2026-12-25T14:30:00Z",
                "00000000-0000000000000001:2026-12-25T14:30:00Z",
                account_jid,
                manifest_plist,
                "2026-12-26T08:00:00Z",
            ),
        )

        # Contacts
        contacts = [
            ("15550100100@s.whatsapp.net", "You", "You", "+1 555-010-0100", "Exploring local archives"),
            ("15550100101@s.whatsapp.net", "Alex Chen", "Alex C.", "+1 555-010-0101", "Weekend trail runner"),
            ("15550100102@s.whatsapp.net", "Maya Lin", "Maya", "+1 555-010-0102", "Coffee & film photography"),
            ("15550100103@s.whatsapp.net", "Sam Rivera", "Sam", "+1 555-010-0103", "Always bringing extra snacks"),
            ("15550100104@s.whatsapp.net", "Jordan Park", "Jordan", "+1 555-010-0104", "Design & hiking"),
            ("15550100105@s.whatsapp.net", "Chris Taylor", "Chris", "+1 555-010-0105", "In the mountains"),
        ]
        conn.executemany(
            """
            INSERT INTO contacts (jid, display_name, push_name, phone_number, about_text)
            VALUES (?, ?, ?, ?, ?)
            """,
            contacts,
        )

        # Synthetic media payloads
        png_sunset = _render_sunset_mountain_png()
        png_coastal = _render_coastal_trail_png()
        pdf_map = _render_minimal_pdf(
            "Coastal Ridge Loop - Trail Map 2026",
            [
                "Distance: 8.2 km | Elevation Gain: 340 m | Est. Time: 2h 45m",
                "Trailhead: North Cove Parking Lot (07:30 meetup)",
                "Waypoints: Ridge Overlook -> Pine Saddle -> Beacon Point",
                "Notes: Bring 1.5L water, windbreaker, and trail snacks.",
            ],
        )
        pdf_book = _render_minimal_pdf(
            "Book Club 2025 - Reading Schedule",
            [
                "Winter Selection: The Quiet Archive",
                "Spring Selection: Maps of Coastal Cities",
                "Notes compiled for group discussion.",
            ],
        )

        sha_sunset, sz_sunset = _save_media_blob(
            vault_dir, conn, png_sunset, ext="png", mime="image/png", source_id=source_id
        )
        sha_coastal, sz_coastal = _save_media_blob(
            vault_dir, conn, png_coastal, ext="png", mime="image/png", source_id=source_id
        )
        sha_map, sz_map = _save_media_blob(
            vault_dir, conn, pdf_map, ext="pdf", mime="application/pdf", source_id=source_id
        )
        sha_book, sz_book = _save_media_blob(
            vault_dir, conn, pdf_book, ext="pdf", mime="application/pdf", source_id=source_id
        )

        # 6 chats (active + inactive mix)
        g_hiking = "120363000000000001@g.us"
        dm_maya = "15550100102@s.whatsapp.net"
        dm_alex = "15550100101@s.whatsapp.net"
        g_books = "120363000000000002@g.us"
        g_reno = "120363000000000003@g.us"
        dm_sam = "15550100103@s.whatsapp.net"

        conn.executemany(
            """
            INSERT INTO chats (chat_jid, display_name, chat_type, created_ts, creator_jid, owner_jid)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (g_hiking, "Weekend Hiking Crew", "group", _ts("2025-04-12T09:00:00Z"), "15550100101@s.whatsapp.net", "15550100101@s.whatsapp.net"),
                (dm_maya, "Maya Lin", "dm", None, None, None),
                (dm_alex, "Alex Chen", "dm", None, None, None),
                (g_books, "Book Club 2025", "group", _ts("2025-01-10T18:00:00Z"), "15550100102@s.whatsapp.net", "15550100102@s.whatsapp.net"),
                (g_reno, "Apartment Renovation", "group", _ts("2026-06-05T10:00:00Z"), account_jid, account_jid),
                (dm_sam, "Sam Rivera", "dm", None, None, None),
            ],
        )

        # Group members
        conn.executemany(
            """
            INSERT INTO group_members (chat_jid, member_jid, display_name, member_tag, is_admin, is_active)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (g_hiking, "15550100101@s.whatsapp.net", "Alex Chen", "Trail Lead", 1, 1),
                (g_hiking, "15550100102@s.whatsapp.net", "Maya Lin", None, 0, 1),
                (g_hiking, "15550100103@s.whatsapp.net", "Sam Rivera", "Carpool", 0, 1),
                (g_hiking, "15550100104@s.whatsapp.net", "Jordan Park", None, 0, 1),
                (g_hiking, account_jid, "You", None, 1, 1),
                (g_books, "15550100102@s.whatsapp.net", "Maya Lin", "Host", 1, 1),
                (g_books, "15550100104@s.whatsapp.net", "Jordan Park", None, 0, 1),
                (g_books, account_jid, "You", None, 0, 1),
                (g_reno, account_jid, "You", None, 1, 1),
                (g_reno, "15550100101@s.whatsapp.net", "Alex Chen", None, 0, 1),
                (g_reno, "15550100103@s.whatsapp.net", "Sam Rivera", None, 0, 1),
            ],
        )

        # 1) Weekend Hiking Crew (rich conversation: links, quote, 2 PNG photos, PDF, Poll, Reactions)
        rel_coastal = f"Message/Media/{g_hiking}/coastal-ridge.png"
        rel_sunset = f"Message/Media/{g_hiking}/ridge-sunset.png"
        rel_map = f"Message/Media/{g_hiking}/trail-map-2026.pdf"

        _insert_message(
            conn,
            chat_jid=g_hiking,
            stanza_id="HIKE-001",
            sent_iso="2026-12-24T09:15:00Z",
            is_from_me=0,
            sender_jid="15550100101@s.whatsapp.net",
            sender_name="Alex Chen",
            text="Morning everyone! Weather looks clear for Saturday. Checking the tide & trail conditions here: https://example.org/trails/coastal-ridge",
            link_title="Coastal Ridge State Park — Trail Conditions",
            link_summary="Open · Clear skies expected Saturday 07:00–14:00 · North Cove parking open",
            source_id=source_id,
            extra={
                "reactions": [
                    {"emoji": "🏔️", "sender_jid": "15550100102@s.whatsapp.net", "from_me": False, "ts_ms": 1766567800000},
                    {"emoji": "👍", "sender_jid": None, "from_me": True, "ts_ms": 1766567850000},
                ]
            },
        )
        _insert_message(
            conn,
            chat_jid=g_hiking,
            stanza_id="HIKE-002",
            sent_iso="2026-12-24T09:22:00Z",
            is_from_me=0,
            sender_jid="15550100102@s.whatsapp.net",
            sender_name="Maya Lin",
            msg_type=1,
            caption="Throwback to last month's coastal overlook — the morning visibility was unreal.",
            media_rel_path=rel_coastal,
            media_sha256=sha_coastal,
            media_mime="image/png",
            media_filename="coastal-ridge.png",
            media_size=sz_coastal,
            is_starred=1,
            source_id=source_id,
            extra={
                "reactions": [
                    {"emoji": "❤️", "sender_jid": "15550100101@s.whatsapp.net", "from_me": False, "ts_ms": 1766568200000},
                    {"emoji": "🔥", "sender_jid": "15550100103@s.whatsapp.net", "from_me": False, "ts_ms": 1766568250000},
                    {"emoji": "❤️", "sender_jid": None, "from_me": True, "ts_ms": 1766568300000},
                ]
            },
        )
        _insert_message(
            conn,
            chat_jid=g_hiking,
            stanza_id="HIKE-003",
            sent_iso="2026-12-24T12:10:00Z",
            is_from_me=1,
            sender_jid=account_jid,
            sender_name="You",
            msg_type=46,
            text="Saturday trail choice?",
            source_id=source_id,
            extra={
                "poll": {
                    "question": "Saturday trail choice?",
                    "selectable_count": 1,
                    "options": [
                        {
                            "text": "Coastal Ridge Loop (8 km)",
                            "votes": 4,
                            "voted_by_me": True,
                            "voters": [
                                "15550100101@s.whatsapp.net",
                                "15550100102@s.whatsapp.net",
                                "15550100103@s.whatsapp.net",
                            ],
                        },
                        {
                            "text": "Pine Valley Waterfall (5 km)",
                            "votes": 2,
                            "voted_by_me": False,
                            "voters": [
                                "15550100104@s.whatsapp.net",
                                "15550100105@s.whatsapp.net",
                            ],
                        },
                        {
                            "text": "Sunrise Summit (12 km)",
                            "votes": 1,
                            "voted_by_me": False,
                            "voters": [
                                "15550100101@s.whatsapp.net",
                            ],
                        },
                    ],
                    "total_votes": 7,
                }
            },
        )
        _insert_message(
            conn,
            chat_jid=g_hiking,
            stanza_id="HIKE-004",
            sent_iso="2026-12-24T12:45:00Z",
            is_from_me=0,
            sender_jid="15550100103@s.whatsapp.net",
            sender_name="Sam Rivera",
            text="I can drive 3 people from Midtown at 06:45 — reply here if you need a seat.",
            quoted_stanza_id="HIKE-001",
            quoted_sender_jid="15550100101@s.whatsapp.net",
            quoted_preview="Morning everyone! Weather looks clear for Saturday.",
            source_id=source_id,
            extra={
                "reactions": [
                    {"emoji": "👍", "sender_jid": "15550100104@s.whatsapp.net", "from_me": False, "ts_ms": 1766580400000},
                ]
            },
        )
        _insert_message(
            conn,
            chat_jid=g_hiking,
            stanza_id="HIKE-005",
            sent_iso="2026-12-25T10:05:00Z",
            is_from_me=0,
            sender_jid="15550100101@s.whatsapp.net",
            sender_name="Alex Chen",
            msg_type=8,
            caption="Updated offline topo route & meetup pin for Saturday.",
            media_rel_path=rel_map,
            media_sha256=sha_map,
            media_mime="application/pdf",
            media_filename="trail-map-2026.pdf",
            media_size=sz_map,
            is_starred=1,
            source_id=source_id,
        )
        _insert_message(
            conn,
            chat_jid=g_hiking,
            stanza_id="HIKE-006",
            sent_iso="2026-12-25T13:50:00Z",
            is_from_me=1,
            sender_jid=account_jid,
            sender_name="You",
            msg_type=1,
            caption="Scouted the west ridge yesterday evening — sunset view was worth the climb!",
            media_rel_path=rel_sunset,
            media_sha256=sha_sunset,
            media_mime="image/png",
            media_filename="ridge-sunset.png",
            media_size=sz_sunset,
            source_id=source_id,
            extra={
                "reactions": [
                    {"emoji": "🏔️", "sender_jid": "15550100101@s.whatsapp.net", "from_me": False, "ts_ms": 1766670700000},
                    {"emoji": "❤️", "sender_jid": "15550100102@s.whatsapp.net", "from_me": False, "ts_ms": 1766670750000},
                    {"emoji": "🔥", "sender_jid": "15550100104@s.whatsapp.net", "from_me": False, "ts_ms": 1766670800000},
                ]
            },
        )
        _add_backup_index(conn, source_id=source_id, rel_path=rel_coastal, size=sz_coastal)
        _add_backup_index(conn, source_id=source_id, rel_path=rel_sunset, size=sz_sunset)
        _add_backup_index(conn, source_id=source_id, rel_path=rel_map, size=sz_map)

        # 2) DM: Maya Lin (recent messages + vaulted photo + overlap -> Safe to Clear)
        rel_maya_photo = f"Message/Media/{dm_maya}/golden-ridge.png"
        _insert_message(
            conn,
            chat_jid=dm_maya,
            stanza_id="MAYA-001",
            sent_iso="2026-12-23T18:10:00Z",
            is_from_me=0,
            sender_jid=dm_maya,
            sender_name="Maya Lin",
            text="Hey! Did you get a chance to export the photos from last weekend?",
            source_id=source_id,
        )
        _insert_message(
            conn,
            chat_jid=dm_maya,
            stanza_id="MAYA-002",
            sent_iso="2026-12-23T18:14:00Z",
            is_from_me=1,
            sender_jid=account_jid,
            sender_name="You",
            msg_type=1,
            caption="Yep! Sending the full-res sunset shot here.",
            media_rel_path=rel_maya_photo,
            media_sha256=sha_sunset,
            media_mime="image/png",
            media_filename="golden-ridge.png",
            media_size=sz_sunset,
            source_id=source_id,
            extra={
                "reactions": [
                    {"emoji": "❤️", "sender_jid": dm_maya, "from_me": False, "ts_ms": 1766513700000},
                ]
            },
        )
        _insert_message(
            conn,
            chat_jid=dm_maya,
            stanza_id="MAYA-003",
            sent_iso="2026-12-25T11:20:00Z",
            is_from_me=0,
            sender_jid=dm_maya,
            sender_name="Maya Lin",
            text="See you at the trailhead on Saturday!",
            source_id=source_id,
        )
        _add_backup_index(conn, source_id=source_id, rel_path=rel_maya_photo, size=sz_sunset)

        # 3) DM: Alex Chen (vaulted media + vault_only -> already cleared from iPhone)
        rel_alex_old = f"Message/Media/{dm_alex}/autumn-coast-2024.png"
        _insert_message(
            conn,
            chat_jid=dm_alex,
            stanza_id="ALEX-001",
            sent_iso="2024-11-18T16:40:00Z",
            is_from_me=0,
            sender_jid=dm_alex,
            sender_name="Alex Chen",
            msg_type=1,
            caption="Archiving this coastal panorama before clearing my phone storage.",
            media_rel_path=rel_alex_old,
            media_sha256=sha_coastal,
            media_mime="image/png",
            media_filename="autumn-coast-2024.png",
            media_size=sz_coastal,
            source_id=source_id,
        )
        _insert_message(
            conn,
            chat_jid=dm_alex,
            stanza_id="ALEX-002",
            sent_iso="2026-12-22T20:05:00Z",
            is_from_me=1,
            sender_jid=account_jid,
            sender_name="You",
            text="Got the GPX track — thanks for putting the route together!",
            source_id=source_id,
        )
        # Note: rel_alex_old intentionally NOT in backup_file_index -> vault_only!

        # 4) Group: Book Club 2025 (older inactive chat -> Safe to Clear, high overlap media)
        rel_book_pdf = f"Message/Media/{g_books}/reading-schedule-2025.pdf"
        rel_book_img1 = f"Message/Media/{g_books}/meetup-photo-1.png"
        rel_book_img2 = f"Message/Media/{g_books}/meetup-photo-2.png"
        _insert_message(
            conn,
            chat_jid=g_books,
            stanza_id="BOOK-001",
            sent_iso="2025-05-14T19:30:00Z",
            is_from_me=0,
            sender_jid="15550100102@s.whatsapp.net",
            sender_name="Maya Lin",
            msg_type=8,
            caption="Spring/Summer reading schedule PDF.",
            media_rel_path=rel_book_pdf,
            media_sha256=sha_book,
            media_mime="application/pdf",
            media_filename="reading-schedule-2025.pdf",
            media_size=sz_book,
            source_id=source_id,
        )
        _insert_message(
            conn,
            chat_jid=g_books,
            stanza_id="BOOK-002",
            sent_iso="2025-06-02T20:15:00Z",
            is_from_me=0,
            sender_jid="15550100104@s.whatsapp.net",
            sender_name="Jordan Park",
            msg_type=1,
            caption="Sunset after the June book club meetup.",
            media_rel_path=rel_book_img1,
            media_sha256=sha_sunset,
            media_mime="image/png",
            media_filename="meetup-photo-1.png",
            media_size=sz_sunset,
            source_id=source_id,
        )
        _insert_message(
            conn,
            chat_jid=g_books,
            stanza_id="BOOK-003",
            sent_iso="2025-06-03T09:00:00Z",
            is_from_me=1,
            sender_jid=account_jid,
            sender_name="You",
            msg_type=1,
            caption="Coastal walk before the next chapter discussion.",
            media_rel_path=rel_book_img2,
            media_sha256=sha_coastal,
            media_mime="image/png",
            media_filename="meetup-photo-2.png",
            media_size=sz_coastal,
            source_id=source_id,
        )
        _add_backup_index(conn, source_id=source_id, rel_path=rel_book_pdf, size=sz_book)
        _add_backup_index(conn, source_id=source_id, rel_path=rel_book_img1, size=sz_sunset)
        _add_backup_index(conn, source_id=source_id, rel_path=rel_book_img2, size=sz_coastal)

        # 5) Group: Apartment Renovation (vaulted media + new_on_iphone pending import)
        rel_reno_done = f"Message/Media/{g_reno}/living-room-palette.png"
        rel_reno_pending1 = f"Message/Media/{g_reno}/kitchen-tile-sample.jpg"
        rel_reno_pending2 = f"Message/Media/{g_reno}/cabinet-measurements.pdf"
        _insert_message(
            conn,
            chat_jid=g_reno,
            stanza_id="RENO-001",
            sent_iso="2026-12-10T14:20:00Z",
            is_from_me=1,
            sender_jid=account_jid,
            sender_name="You",
            msg_type=1,
            caption="Warm coastal palette reference for the hallway.",
            media_rel_path=rel_reno_done,
            media_sha256=sha_coastal,
            media_mime="image/png",
            media_filename="living-room-palette.png",
            media_size=sz_coastal,
            source_id=source_id,
        )
        _insert_message(
            conn,
            chat_jid=g_reno,
            stanza_id="RENO-002",
            sent_iso="2026-12-20T15:05:00Z",
            is_from_me=0,
            sender_jid="15550100103@s.whatsapp.net",
            sender_name="Sam Rivera",
            msg_type=1,
            caption="Dropped off the matte ceramic tile sample photo.",
            media_rel_path=rel_reno_pending1,
            media_sha256=None,
            media_mime="image/jpeg",
            media_filename="kitchen-tile-sample.jpg",
            media_size=184320,
            source_id=source_id,
        )
        _insert_message(
            conn,
            chat_jid=g_reno,
            stanza_id="RENO-003",
            sent_iso="2026-12-21T11:30:00Z",
            is_from_me=0,
            sender_jid="15550100101@s.whatsapp.net",
            sender_name="Alex Chen",
            msg_type=8,
            caption="Updated cabinet measurements PDF.",
            media_rel_path=rel_reno_pending2,
            media_sha256=None,
            media_mime="application/pdf",
            media_filename="cabinet-measurements.pdf",
            media_size=94208,
            source_id=source_id,
        )
        _add_backup_index(conn, source_id=source_id, rel_path=rel_reno_done, size=sz_coastal)
        _add_backup_index(conn, source_id=source_id, rel_path=rel_reno_pending1, size=184320)
        _add_backup_index(conn, source_id=source_id, rel_path=rel_reno_pending2, size=94208)

        # 6) DM: Sam Rivera (text-only chat)
        _insert_message(
            conn,
            chat_jid=dm_sam,
            stanza_id="SAM-001",
            sent_iso="2026-12-24T17:10:00Z",
            is_from_me=0,
            sender_jid=dm_sam,
            sender_name="Sam Rivera",
            text="Bringing thermoses of hot tea and trail mix on Saturday morning.",
            source_id=source_id,
        )
        _insert_message(
            conn,
            chat_jid=dm_sam,
            stanza_id="SAM-002",
            sent_iso="2026-12-24T17:15:00Z",
            is_from_me=1,
            sender_jid=account_jid,
            sender_name="You",
            text="Awesome — I'll grab extra granola bars and a first-aid kit.",
            source_id=source_id,
            extra={
                "reactions": [
                    {"emoji": "👍", "sender_jid": dm_sam, "from_me": False, "ts_ms": 1766596550000},
                ]
            },
        )

        recompute_chat_stats(conn)
        conn.commit()
    finally:
        conn.close()


def _populate_work_vault(vault_dir: Path) -> None:
    init_vault_db(vault_dir)
    conn = connect_vault(vault_dir)
    try:
        account_jid = "15550100200@s.whatsapp.net"
        source_id = "demo-work-2026-12-24"
        manifest_plist = plistlib.dumps(
            {
                "Device Name": "Demo Work iPhone",
                "Product Type": "iPhone16,1",
                "Unique Identifier": "00000000-0000000000000002",
                "IsEncrypted": True,
            },
            fmt=plistlib.FMT_BINARY,
        )
        conn.execute(
            """
            INSERT INTO sources (
                source_id, label, source_type, uri, is_encrypted, device_name,
                device_udid, snapshot_date, backup_fingerprint, account_jid,
                manifest_plist, ingested_at
            )
            VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                source_id,
                "Demo Work iPhone",
                "local_ios_backup",
                "/Demo/Backups/Demo-Work-iPhone",
                "Demo Work iPhone",
                "00000000-0000000000000002",
                "2026-12-24T18:00:00Z",
                "00000000-0000000000000002:2026-12-24T18:00:00Z",
                account_jid,
                manifest_plist,
                "2026-12-26T08:05:00Z",
            ),
        )

        conn.executemany(
            """
            INSERT INTO contacts (jid, display_name, push_name, phone_number, about_text)
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (account_jid, "You", "You", "+1 555-010-0200", "Work account"),
                ("15550100104@s.whatsapp.net", "Jordan Park", "Jordan", "+1 555-010-0104", "Product Design"),
                ("15550100105@s.whatsapp.net", "Chris Taylor", "Chris", "+1 555-010-0105", "Engineering"),
            ],
        )

        g_launch = "120363000000000010@g.us"
        dm_jordan = "15550100104@s.whatsapp.net"

        conn.executemany(
            """
            INSERT INTO chats (chat_jid, display_name, chat_type, created_ts, creator_jid, owner_jid)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (g_launch, "Product Launch Team", "group", _ts("2026-10-01T09:00:00Z"), account_jid, account_jid),
                (dm_jordan, "Jordan Park", "dm", None, None, None),
            ],
        )

        conn.executemany(
            """
            INSERT INTO group_members (chat_jid, member_jid, display_name, member_tag, is_admin, is_active)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (g_launch, account_jid, "You", None, 1, 1),
                (g_launch, "15550100104@s.whatsapp.net", "Jordan Park", "Design Lead", 1, 1),
                (g_launch, "15550100105@s.whatsapp.net", "Chris Taylor", "Release Eng", 0, 1),
            ],
        )

        pdf_launch = _render_minimal_pdf(
            "Q1 Product Launch Checklist",
            [
                "1. Finalize release notes & onboarding screenshots",
                "2. Verify signed macOS DMG installer checksums",
                "3. Publish documentation & quickstart guide",
            ],
        )
        sha_launch, sz_launch = _save_media_blob(
            vault_dir, conn, pdf_launch, ext="pdf", mime="application/pdf", source_id=source_id
        )
        rel_launch_doc = f"Message/Media/{g_launch}/q1-launch-checklist.pdf"

        _insert_message(
            conn,
            chat_jid=g_launch,
            stanza_id="WORK-001",
            sent_iso="2026-12-23T15:00:00Z",
            is_from_me=0,
            sender_jid="15550100105@s.whatsapp.net",
            sender_name="Chris Taylor",
            text="All release candidates passed verification on macOS.",
            source_id=source_id,
        )
        _insert_message(
            conn,
            chat_jid=g_launch,
            stanza_id="WORK-002",
            sent_iso="2026-12-24T10:30:00Z",
            is_from_me=1,
            sender_jid=account_jid,
            sender_name="You",
            msg_type=8,
            caption="Attached the Q1 launch checklist PDF.",
            media_rel_path=rel_launch_doc,
            media_sha256=sha_launch,
            media_mime="application/pdf",
            media_filename="q1-launch-checklist.pdf",
            media_size=sz_launch,
            source_id=source_id,
        )
        _add_backup_index(conn, source_id=source_id, rel_path=rel_launch_doc, size=sz_launch)

        _insert_message(
            conn,
            chat_jid=dm_jordan,
            stanza_id="JORD-001",
            sent_iso="2026-12-24T16:45:00Z",
            is_from_me=0,
            sender_jid=dm_jordan,
            sender_name="Jordan Park",
            text="Screenshots are ready for review whenever you're free.",
            source_id=source_id,
        )
        _insert_message(
            conn,
            chat_jid=dm_jordan,
            stanza_id="JORD-002",
            sent_iso="2026-12-24T17:00:00Z",
            is_from_me=1,
            sender_jid=account_jid,
            sender_name="You",
            text="Looks crisp! Let's include all four views in the README.",
            source_id=source_id,
        )

        recompute_chat_stats(conn)
        conn.commit()
    finally:
        conn.close()


def build_demo_vaults(out_dir: Path, *, reset: bool = True) -> dict[str, Path]:
    """Generate personal_vault, work_vault, and locations.json inside out_dir."""
    out_dir = out_dir.expanduser().resolve(strict=False)
    personal_dir = out_dir / "personal_vault"
    work_dir = out_dir / "work_vault"
    registry_path = out_dir / "locations.json"

    if reset:
        for d in (personal_dir, work_dir):
            if d.exists():
                shutil.rmtree(d)
        if registry_path.exists():
            registry_path.unlink()

    out_dir.mkdir(parents=True, exist_ok=True)
    _populate_personal_vault(personal_dir)
    _populate_work_vault(work_dir)

    registry = LocationRegistry(registry_path)
    registry.add(personal_dir, set_active=True)
    registry.add(work_dir, set_active=False)

    return {
        "out_dir": out_dir,
        "personal_vault": personal_dir,
        "work_vault": work_dir,
        "registry": registry_path,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate 100% synthetic demo WhatsApp vaults for screenshots."
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Output directory where personal_vault, work_vault, and locations.json will be created.",
    )
    args = parser.parse_args(argv)
    paths = build_demo_vaults(Path(args.out))
    print(f"Created demo vaults in {paths['out_dir']}:")
    print(f"  - {paths['personal_vault']} (active, +1 555-010-0100)")
    print(f"  - {paths['work_vault']} (+1 555-010-0200)")
    print(f"  - {paths['registry']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
