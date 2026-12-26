"""Unit tests for MT 19/23/30 template & interactive message parsing, backfill, and UI rendering."""

from __future__ import annotations

import json
import plistlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wa_vault.ingest import (
    CORE_DATA_EPOCH,
    backfill_template_messages,
    ingest_from_decrypted_files,
)
from wa_vault.proto import extract_template_metadata
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import WEB_DIR


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _proto_varint(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


def _proto_bytes(field_num: int, payload: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(payload)) + payload


def _build_tpl_24(
    *,
    title: str | None = None,
    body: str | None = None,
    footer: str | None = None,
    buttons: list[tuple[str, str, str | None, int | None]] = (),
) -> bytes:
    """Build synthetic ZMETADATA field 24 -> field 1 payload (MT 19 / MT 23).

    Each button tuple is (kind, label, value, index) where kind is "reply" or "url".
    """
    inner = bytearray()
    if title is not None:
        inner += _proto_bytes(2, title.encode("utf-8"))
    if body is not None:
        inner += _proto_bytes(6, body.encode("utf-8"))
    if footer is not None:
        inner += _proto_bytes(7, footer.encode("utf-8"))
    for kind, label, value, idx in buttons:
        entry = bytearray()
        if kind == "reply":
            sub = _proto_bytes(1, label.encode("utf-8"))
            if value is not None:
                sub += _proto_bytes(2, value.encode("utf-8"))
            entry += _proto_bytes(1, sub)
        elif kind == "url":
            sub = _proto_bytes(1, label.encode("utf-8"))
            if value is not None:
                sub += _proto_bytes(2, value.encode("utf-8"))
            entry += _proto_bytes(2, sub)
        if idx is not None:
            entry += _proto_varint(4, idx)
        inner += _proto_bytes(8, bytes(entry))
    return _proto_bytes(24, _proto_bytes(1, bytes(inner)))


def _build_tpl_43(
    *,
    body: str | None = None,
    footer: str | None = None,
    buttons: list[tuple[str, str | None]] = (),
) -> bytes:
    """Build synthetic ZMETADATA field 43 -> field 1 payload (MT 30)."""
    inner = bytearray()
    if body is not None:
        inner += _proto_bytes(2, body.encode("utf-8"))
    if footer is not None:
        inner += _proto_bytes(3, footer.encode("utf-8"))
    for label, payload in buttons:
        sub = _proto_bytes(1, label.encode("utf-8"))
        if payload is not None:
            sub += _proto_bytes(3, payload.encode("utf-8"))
        inner += _proto_bytes(5, _proto_bytes(2, sub))
    return _proto_bytes(43, _proto_bytes(1, bytes(inner)))


def _build_reaction_receipt(emoji: str, sender_jid: str, ts_ms: int = 1700000000000) -> bytes:
    rx = (
        _proto_bytes(1, b"RX-1")
        + _proto_bytes(2, sender_jid.encode("utf-8"))
        + _proto_bytes(3, emoji.encode("utf-8"))
        + _proto_varint(4, ts_ms)
        + _proto_varint(5, 0)
    )
    return _proto_bytes(7, _proto_bytes(1, rx))


def _create_synthetic_chatstorage(
    path: Path,
    messages: list[tuple[str, int, str | None, bytes | None, bytes | None]],
) -> None:
    """Create minimal synthetic ChatStorage.sqlite.

    Each message tuple is (stanza_id, msg_type, text, zmetadata, zreceiptinfo).
    """
    conn = sqlite3.connect(str(path))
    conn.executescript(
        """
        CREATE TABLE ZWACHATSESSION (
            Z_PK INTEGER PRIMARY KEY,
            ZCONTACTJID TEXT,
            ZPARTNERNAME TEXT,
            ZSESSIONTYPE INTEGER,
            ZMESSAGECOUNTER INTEGER
        );
        CREATE TABLE ZWAMEDIAITEM (
            Z_PK INTEGER PRIMARY KEY,
            ZMETADATA BLOB,
            ZMEDIALOCALPATH TEXT,
            ZTITLE TEXT,
            ZVCARDSTRING TEXT,
            ZVCARDNAME TEXT,
            ZLATITUDE REAL,
            ZLONGITUDE REAL,
            ZMOVIEDURATION REAL
        );
        CREATE TABLE ZWAMESSAGEINFO (
            Z_PK INTEGER PRIMARY KEY,
            ZRECEIPTINFO BLOB
        );
        CREATE TABLE ZWAMESSAGE (
            Z_PK INTEGER PRIMARY KEY,
            ZCHATSESSION INTEGER,
            ZSTANZAID TEXT,
            ZMESSAGEDATE REAL,
            ZISFROMME INTEGER,
            ZFROMJID TEXT,
            ZMESSAGETYPE INTEGER,
            ZGROUPEVENTTYPE INTEGER,
            ZTEXT TEXT,
            ZSTARRED INTEGER,
            ZMEDIAITEM INTEGER,
            ZMESSAGEINFO INTEGER
        );
        """
    )
    conn.execute(
        "INSERT INTO ZWACHATSESSION (Z_PK, ZCONTACTJID, ZPARTNERNAME, ZSESSIONTYPE, ZMESSAGECOUNTER) "
        "VALUES (1, '10000000001@s.whatsapp.net', 'Demo Service', 0, ?)",
        (len(messages),),
    )
    base_ts = 1700000000.0 - CORE_DATA_EPOCH
    for idx, (stanza_id, msg_type, text, zmeta, zreceipt) in enumerate(messages, start=1):
        media_pk = None
        if zmeta is not None:
            conn.execute("INSERT INTO ZWAMEDIAITEM (Z_PK, ZMETADATA) VALUES (?, ?)", (idx, zmeta))
            media_pk = idx
        info_pk = None
        if zreceipt is not None:
            conn.execute("INSERT INTO ZWAMESSAGEINFO (Z_PK, ZRECEIPTINFO) VALUES (?, ?)", (idx, zreceipt))
            info_pk = idx
        conn.execute(
            "INSERT INTO ZWAMESSAGE ("
            "Z_PK, ZCHATSESSION, ZSTANZAID, ZMESSAGEDATE, ZISFROMME, ZFROMJID, "
            "ZMESSAGETYPE, ZGROUPEVENTTYPE, ZTEXT, ZSTARRED, ZMEDIAITEM, ZMESSAGEINFO"
            ") VALUES (?, 1, ?, ?, 0, '10000000001@s.whatsapp.net', ?, 0, ?, 0, ?, ?)",
            (idx, stanza_id, base_ts + idx * 60, msg_type, text, media_pk, info_pk),
        )
    conn.commit()
    conn.close()


class TemplateProtoTests(unittest.TestCase):
    def test_mt19_full_with_unsafe_urls_dropped_and_indices_sorted(self) -> None:
        blob = _build_tpl_24(
            title="Order Update",
            body="Your package has shipped.",
            footer="Automated notice",
            buttons=[
                ("url", "Track Order", "https://example.com/track/123", 2),
                ("reply", "Got it", "ack-1", 0),
                ("url", "Bad JS", "javascript:alert(1)", 1),
                ("url", "Bad Data", "data:text/html,<script>alert(1)</script>", 3),
                ("url", "Bad Host", "http://[invalid", 4),
            ],
        )
        parsed = extract_template_metadata(blob)
        self.assertEqual(
            parsed,
            {
                "title": "Order Update",
                "body": "Your package has shipped.",
                "footer": "Automated notice",
                "buttons": [
                    {"kind": "reply", "label": "Got it"},
                    {"kind": "url", "label": "Track Order", "url": "https://example.com/track/123"},
                ],
            },
        )

    def test_mt23_body_and_http_url(self) -> None:
        blob = _build_tpl_24(
            body="Check your monthly summary.",
            buttons=[("url", "Open Summary", "http://example.org/summary", 0)],
        )
        parsed = extract_template_metadata(blob)
        self.assertEqual(
            parsed,
            {
                "title": None,
                "body": "Check your monthly summary.",
                "footer": None,
                "buttons": [
                    {"kind": "url", "label": "Open Summary", "url": "http://example.org/summary"},
                ],
            },
        )

    def test_mt30_body_footer_and_reply_buttons(self) -> None:
        blob = _build_tpl_43(
            body="Confirm your appointment slot?",
            footer="Reply to update",
            buttons=[("Confirm", "slot_yes"), ("Reschedule", "slot_no")],
        )
        parsed = extract_template_metadata(blob)
        self.assertEqual(
            parsed,
            {
                "title": None,
                "body": "Confirm your appointment slot?",
                "footer": "Reply to update",
                "buttons": [
                    {"kind": "reply", "label": "Confirm"},
                    {"kind": "reply", "label": "Reschedule"},
                ],
            },
        )

    def test_prefers_field_24_over_43(self) -> None:
        blob = _build_tpl_24(body="From 24") + _build_tpl_43(body="From 43")
        parsed = extract_template_metadata(blob)
        assert parsed is not None
        self.assertEqual(parsed["body"], "From 24")

    def test_malformed_and_empty_inputs_return_none(self) -> None:
        for bad in (
            None,
            b"",
            b"bplist00\x00\x01\x02",
            b"\xff\xff\xff\xff",
            _proto_bytes(24, b"\x0a\x99"),
            _proto_bytes(43, b""),
            _proto_bytes(99, b"unrelated"),
        ):
            self.assertIsNone(extract_template_metadata(bad))


class TemplateBackfillAndIngestTests(unittest.TestCase):
    def test_backfill_merges_preserves_reactions_updates_fts_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            chat_db = root / "ChatStorage.sqlite"
            init_vault_db(vault_dir)

            tpl19 = _build_tpl_24(
                title="Receipt Ready",
                body="UniqueAlphaShipment notice",
                footer="Do not reply",
                buttons=[
                    ("reply", "Thanks", "id-1", 0),
                    ("url", "View Receipt", "https://example.com/r/1", 1),
                    ("url", "Blocked", "javascript:alert(1)", 2),
                ],
            )
            tpl23_body_only = _build_tpl_24(body="UniqueBetaSummary ready")
            tpl30 = _build_tpl_43(
                body="UniqueGammaAppointment reminder",
                footer="Clinic Desk",
                buttons=[("Confirm", "yes"), ("Cancel", "no")],
            )
            tpl19_existing_text = _build_tpl_24(
                title="Alert",
                body="ShouldNotOverwriteBody",
                footer="System",
            )
            _create_synthetic_chatstorage(
                chat_db,
                [
                    ("T19-1", 19, None, tpl19, None),
                    ("T23-1", 23, None, tpl23_body_only, None),
                    ("T30-1", 30, None, tpl30, None),
                    ("T19-2", 19, None, tpl19_existing_text, None),
                    ("T00-1", 0, "Regular text", tpl19, None),
                ],
            )

            existing_reactions = [
                {"emoji": "👍", "sender_jid": "10000000002@s.whatsapp.net", "from_me": False, "ts_ms": 1}
            ]
            vconn = connect_vault(vault_dir)
            try:
                vconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type) "
                    "VALUES ('10000000001@s.whatsapp.net', 'Demo Service', 'dm')"
                )
                vconn.executemany(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, extra_json) "
                    "VALUES ('10000000001@s.whatsapp.net', ?, ?, 0, ?, ?, ?)",
                    [
                        ("T19-1", 1700000060.0, 19, None, json.dumps({"reactions": existing_reactions})),
                        ("T23-1", 1700000120.0, 23, "", None),
                        ("T30-1", 1700000180.0, 30, None, None),
                        ("T19-2", 1700000240.0, 19, "Existing body text", None),
                        ("T00-1", 1700000300.0, 0, "Regular text", None),
                    ],
                )
                vconn.commit()
            finally:
                vconn.close()

            stats = backfill_template_messages(vault_dir, chat_db)
            self.assertEqual(
                stats,
                {
                    "scanned": 4,
                    "matched": 4,
                    "updated": 4,
                    "texts_updated": 3,
                    "templates_updated": 3,
                },
            )

            vconn = connect_vault(vault_dir, readonly=True)
            try:
                rows = {
                    r["stanza_id"]: r
                    for r in vconn.execute(
                        "SELECT stanza_id, text, extra_json FROM messages"
                    ).fetchall()
                }
                self.assertEqual(rows["T19-1"]["text"], "UniqueAlphaShipment notice")
                ex19 = json.loads(rows["T19-1"]["extra_json"])
                self.assertEqual(ex19["reactions"], existing_reactions)
                self.assertNotIn("body", ex19["template"])
                self.assertEqual(
                    ex19["template"],
                    {
                        "title": "Receipt Ready",
                        "footer": "Do not reply",
                        "buttons": [
                            {"kind": "reply", "label": "Thanks"},
                            {"kind": "url", "label": "View Receipt", "url": "https://example.com/r/1"},
                        ],
                    },
                )

                self.assertEqual(rows["T23-1"]["text"], "UniqueBetaSummary ready")
                self.assertIsNone(rows["T23-1"]["extra_json"])

                self.assertEqual(rows["T30-1"]["text"], "UniqueGammaAppointment reminder")
                ex30 = json.loads(rows["T30-1"]["extra_json"])
                self.assertNotIn("body", ex30["template"])
                self.assertEqual(
                    ex30["template"],
                    {
                        "footer": "Clinic Desk",
                        "buttons": [
                            {"kind": "reply", "label": "Confirm"},
                            {"kind": "reply", "label": "Cancel"},
                        ],
                    },
                )

                self.assertEqual(rows["T19-2"]["text"], "Existing body text")
                ex19_2 = json.loads(rows["T19-2"]["extra_json"])
                self.assertNotIn("body", ex19_2["template"])
                self.assertEqual(ex19_2["template"], {"title": "Alert", "footer": "System"})

                self.assertEqual(rows["T00-1"]["text"], "Regular text")
                self.assertIsNone(rows["T00-1"]["extra_json"])

                for token, expected_stanza in (
                    ("UniqueAlphaShipment", "T19-1"),
                    ("UniqueBetaSummary", "T23-1"),
                    ("UniqueGammaAppointment", "T30-1"),
                ):
                    hits = vconn.execute(
                        "SELECT m.stanza_id FROM messages_fts f "
                        "JOIN messages m ON m.id = f.rowid "
                        "WHERE messages_fts MATCH ?",
                        (token,),
                    ).fetchall()
                    self.assertEqual([h["stanza_id"] for h in hits], [expected_stanza])
            finally:
                vconn.close()

            stats_second = backfill_template_messages(vault_dir, chat_db)
            self.assertEqual(
                stats_second,
                {
                    "scanned": 4,
                    "matched": 4,
                    "updated": 0,
                    "texts_updated": 0,
                    "templates_updated": 0,
                },
            )

    def test_ingest_populates_template_text_and_preserves_reactions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            chat_db = root / "ChatStorage.sqlite"
            manifest_db = root / "Manifest.db"
            manifest_plist = root / "Manifest.plist"

            mconn = sqlite3.connect(str(manifest_db))
            mconn.execute(
                "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"
            )
            mconn.commit()
            mconn.close()
            manifest_plist.write_bytes(plistlib.dumps({"IsEncrypted": False}, fmt=plistlib.FMT_BINARY))

            tpl19 = _build_tpl_24(
                title="Dispatch",
                body="IngestedTemplateBody",
                footer="Support",
                buttons=[("url", "Open", "https://example.com/open", 0)],
            )
            receipt = _build_reaction_receipt("👍", "10000000002@s.whatsapp.net")
            _create_synthetic_chatstorage(chat_db, [("ING-19", 19, None, tpl19, receipt)])

            ingest_from_decrypted_files(
                vault_dir=vault_dir,
                source_id="src-test",
                label="Test Backup",
                source_uri="file:///synthetic",
                chat_db_path=chat_db,
                manifest_db_path=manifest_db,
                manifest_plist_path=manifest_plist,
            )

            vconn = connect_vault(vault_dir, readonly=True)
            try:
                row = vconn.execute(
                    "SELECT text, extra_json FROM messages WHERE stanza_id = 'ING-19'"
                ).fetchone()
                self.assertEqual(row["text"], "IngestedTemplateBody")
                ex = json.loads(row["extra_json"])
                self.assertNotIn("body", ex["template"])
                self.assertEqual(
                    ex["template"],
                    {
                        "title": "Dispatch",
                        "footer": "Support",
                        "buttons": [{"kind": "url", "label": "Open", "url": "https://example.com/open"}],
                    },
                )
                self.assertEqual(len(ex["reactions"]), 1)
                self.assertEqual(ex["reactions"][0]["emoji"], "👍")
            finally:
                vconn.close()


class TemplateFrontendWiringTests(unittest.TestCase):
    def test_app_js_and_styles_wire_template_classes_safely(self) -> None:
        app_js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        styles = (WEB_DIR / "styles.css").read_text(encoding="utf-8")

        for cls in ("tpl-title", "tpl-footer", "tpl-buttons", "tpl-btn-url", "tpl-btn-reply"):
            self.assertIn(cls, app_js)
            self.assertIn(f".{cls}", styles)
        self.assertIn('target="_blank" rel="noopener noreferrer"', app_js)
        self.assertIn("/^https?:\\/\\//i.test(safeUrl)", app_js)


if __name__ == "__main__":
    unittest.main()
