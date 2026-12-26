"""Unit tests for polls, reactions, per-group member tags, non-destructive refresh, and server name resolution."""

from __future__ import annotations

import base64
import json
import os
import plistlib
import sqlite3
import struct
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.keywrap import aes_key_wrap

from wa_vault.ingest import (
    CORE_DATA_EPOCH,
    _extract_chatstorage_lid_map,
    _load_lid_map,
    ingest_from_decrypted_files,
    refresh_vault_metadata_from_chatstorage,
)
from wa_vault.locations import merge_vaults
from wa_vault.proto import extract_poll_metadata, extract_reactions
from wa_vault.schema import connect_vault
from wa_vault.server import _format_last_message_preview, create_server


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


def _encode_member_tag(label: str) -> str:
    return "+" + base64.b64encode(_proto_bytes(1, label.encode("utf-8")) + _proto_varint(2, 1787576208)).decode("ascii")


def _tlv(tag: str, val: bytes) -> bytes:
    return tag.encode("ascii") + struct.pack(">I", len(val)) + val


def _make_manifest_plist(password: str, class_keys: dict[int, bytes]) -> bytes:
    salt = os.urandom(20)
    dpsl = os.urandom(20)
    parts = [
        _tlv("VERS", struct.pack(">I", 5)),
        _tlv("TYPE", struct.pack(">I", 1)),
        _tlv("UUID", os.urandom(16)),
        _tlv("SALT", salt),
        _tlv("ITER", struct.pack(">I", 100)),
        _tlv("DPWT", struct.pack(">I", 1)),
        _tlv("DPIC", struct.pack(">I", 100)),
        _tlv("DPSL", dpsl),
    ]
    key = os.urandom(32)
    for clas, ckey in class_keys.items():
        parts.extend(
            [
                _tlv("UUID", os.urandom(16)),
                _tlv("CLAS", struct.pack(">I", clas)),
                _tlv("WRAP", struct.pack(">I", 2)),
                _tlv("KTYP", struct.pack(">I", 0)),
                _tlv("WPKY", aes_key_wrap(key, ckey)),
            ]
        )
    return plistlib.dumps({"IsEncrypted": True, "BackupKeyBag": b"".join(parts)}, fmt=plistlib.FMT_BINARY)


def _make_manifest_db(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"
    )
    conn.commit()
    conn.close()


def _build_poll_receipt(
    *,
    question: str,
    options: list[str],
    selectable_count: int = 0,
    votes: list[tuple[str, int, list[int] | None, bool]] = (),
    my_vote: tuple[list[int] | None, bool] | None = None,
) -> bytes:
    """Build a synthetic ZWAMESSAGEINFO.ZRECEIPTINFO blob with field 8 poll data."""
    parts = [_proto_bytes(2, question.encode("utf-8"))]
    for opt in options:
        parts.append(_proto_bytes(3, _proto_bytes(1, opt.encode("utf-8"))))
    if selectable_count:
        parts.append(_proto_varint(4, selectable_count))
    for voter_jid, ts_ms, indices, packed in votes:
        vparts = [
            _proto_varint(2, ts_ms),
            _proto_bytes(4, voter_jid.encode("utf-8")),
        ]
        if indices is not None:
            if packed:
                vparts.append(_proto_bytes(1, b"".join(_encode_varint(i) for i in indices)))
            else:
                for i in indices:
                    vparts.append(_proto_varint(1, i))
        parts.append(_proto_bytes(5, b"".join(vparts)))
    if my_vote is not None:
        m_indices, include_meta = my_vote
        mparts: list[bytes] = []
        if m_indices is not None:
            for i in m_indices:
                mparts.append(_proto_varint(1, i))
        if include_meta:
            mparts.append(_proto_varint(2, 1700000999000))
            mparts.append(_proto_bytes(3, b"MYPOLLVOTE1"))
        parts.append(_proto_bytes(6, b"".join(mparts)))
    return _proto_bytes(8, b"".join(parts))


def _build_reactions_receipt(entries: list[tuple[str, str | None, str, int, int]]) -> bytes:
    """Build field 7 reactions protobuf: (stanza_id, sender_jid_or_none, emoji, ts_ms, flag)."""
    items = []
    for stanza_id, sender_jid, emoji, ts_ms, flag in entries:
        eparts = [_proto_bytes(1, stanza_id.encode("utf-8"))]
        if sender_jid is not None:
            eparts.append(_proto_bytes(2, sender_jid.encode("utf-8")))
        if emoji:
            eparts.append(_proto_bytes(3, emoji.encode("utf-8")))
        if ts_ms:
            eparts.append(_proto_varint(4, ts_ms))
        if flag:
            eparts.append(_proto_varint(5, flag))
        items.append(_proto_bytes(1, b"".join(eparts)))
    return _proto_bytes(7, b"".join(items))


class TestPollsReactionsAndTags(unittest.TestCase):
    def test_extract_poll_metadata(self) -> None:
        self.assertIsNone(extract_poll_metadata(None))
        self.assertIsNone(extract_poll_metadata(b""))
        self.assertIsNone(extract_poll_metadata(b"bplist00\x01\x02"))

        # Single-choice poll with omitted f1=0 for both another voter and owner (with f2/f3 metadata),
        # plus a voter who changed vote from option 0 to option 1 at a later ts_ms.
        blob_single = _build_poll_receipt(
            question="Lunch spot?",
            options=["Tacos", "Ramen", "Salad"],
            selectable_count=1,
            votes=[
                ("101@lid", 1000, None, False),  # omitted f1 -> [0]
                ("102@lid", 1000, None, False),  # initial vote [0]
                ("102@lid", 2000, [1], False),   # changed vote -> [1]
                ("103@lid", 1500, [2], False),
                ("103@lid", 2500, [], True),     # empty packed f1 -> retracted vote
            ],
            my_vote=(None, True),  # omitted f1 + f2/f3 present -> [0]
        )
        poll = extract_poll_metadata(blob_single)
        self.assertIsNotNone(poll)
        assert poll is not None
        self.assertEqual(poll["question"], "Lunch spot?")
        self.assertEqual(poll["selectable_count"], 1)
        self.assertEqual(poll["total_votes"], 3)
        self.assertEqual(
            poll["options"],
            [
                {"text": "Tacos", "votes": 2, "voted_by_me": True, "voters": ["101@lid"]},
                {"text": "Ramen", "votes": 1, "voted_by_me": False, "voters": ["102@lid"]},
                {"text": "Salad", "votes": 0, "voted_by_me": False, "voters": []},
            ],
        )

        # Multi-choice poll (omitted f4 -> selectable_count=0) with packed varints & empty f6
        blob_multi = _build_poll_receipt(
            question="Available days?",
            options=["Mon", "Tue", "Wed"],
            selectable_count=0,
            votes=[("101@lid", 3000, [0, 2], True)],
            my_vote=([], False),
        )
        mpoll = extract_poll_metadata(blob_multi)
        self.assertIsNotNone(mpoll)
        assert mpoll is not None
        self.assertEqual(mpoll["selectable_count"], 0)
        self.assertEqual(mpoll["total_votes"], 2)
        self.assertFalse(mpoll["options"][0]["voted_by_me"])
        self.assertEqual(mpoll["options"][0]["voters"], ["101@lid"])
        self.assertEqual(mpoll["options"][2]["voters"], ["101@lid"])

    def test_extract_reactions(self) -> None:
        self.assertEqual(extract_reactions(None), [])
        self.assertEqual(extract_reactions(b""), [])
        self.assertEqual(extract_reactions(b"bplist00xyz"), [])

        blob = _build_reactions_receipt(
            [
                ("R1", "101@lid", "👍", 1000, 0),
                ("R2", "101@lid", "❤️", 2000, 0),       # changed emoji
                ("R3", "102@lid", "😂", 1500, 0),
                ("R4", "102@lid", "", 2500, 0),         # removed reaction (empty f3)
                ("R5", None, "👨‍👩‍👧", 1800, 1),          # from_me with omitted f2 and ZWJ emoji
            ]
        )
        rx = extract_reactions(blob)
        self.assertEqual(
            rx,
            [
                {"emoji": "👨‍👩‍👧", "sender_jid": None, "from_me": True, "ts_ms": 1800},
                {"emoji": "❤️", "sender_jid": "101@lid", "from_me": False, "ts_ms": 2000},
            ],
        )

    def test_per_group_member_tag_ssot_and_lid_device_stripping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            vault_b = root / "vault_b"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))
            man = root / "man.sqlite"
            _make_manifest_db(man)

            # LID map with :0 device suffixes
            lid_db = root / "LID.sqlite"
            lconn = sqlite3.connect(str(lid_db))
            lconn.execute("CREATE TABLE ZWAIDENTIFIERMAPPING (ZLID TEXT, ZPNJID TEXT)")
            lconn.execute(
                "INSERT INTO ZWAIDENTIFIERMAPPING VALUES ('555001:0@lid', '15550101001:0@s.whatsapp.net')"
            )
            lconn.commit()
            lconn.close()
            lid_map = _load_lid_map(lid_db)
            self.assertEqual(lid_map.get("555001@lid"), "15550101001@s.whatsapp.net")

            t0 = 1767225600 - CORE_DATA_EPOCH
            chat_db = root / "chat.sqlite"
            conn = sqlite3.connect(str(chat_db))
            conn.executescript(
                """
                CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT);
                CREATE TABLE ZWAMESSAGE (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZSTANZAID TEXT,
                    ZMESSAGEDATE REAL, ZISFROMME INTEGER, ZFROMJID TEXT, ZGROUPMEMBER INTEGER,
                    ZPUSHNAME TEXT, ZMESSAGETYPE INTEGER, ZGROUPEVENTTYPE INTEGER, ZMEDIAITEM INTEGER,
                    ZSTARRED INTEGER, ZTEXT TEXT, ZMESSAGEINFO INTEGER, ZTOJID TEXT
                );
                CREATE TABLE ZWAMEDIAITEM (
                    Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT, ZTITLE TEXT,
                    ZVCARDNAME TEXT, ZVCARDSTRING TEXT, ZLATITUDE REAL, ZLONGITUDE REAL,
                    ZMOVIEDURATION INTEGER, ZMETADATA BLOB
                );
                CREATE TABLE ZWAMESSAGEINFO (Z_PK INTEGER PRIMARY KEY, ZRECEIPTINFO BLOB);
                CREATE TABLE ZWAGROUPMEMBER (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZMEMBERJID TEXT,
                    ZCONTACTNAME TEXT, ZFIRSTNAME TEXT, ZISADMIN INTEGER, ZISACTIVE INTEGER
                );
                CREATE TABLE ZWAPROFILEPUSHNAME (ZJID TEXT, ZPUSHNAME TEXT);
                """
            )
            tag_school = _encode_member_tag("School Dad")
            tag_empty = "+" + base64.b64encode(_proto_varint(2, 0)).decode("ascii")
            grp_a = "15550109000-111@g.us"
            grp_b = "15550109000-222@g.us"
            m_lid = "555001@lid"
            m_unmapped_lid = "777002@lid"
            conn.executemany(
                "INSERT INTO ZWACHATSESSION VALUES (?, ?, ?)",
                [(1, grp_a, "Parents Group"), (2, grp_b, "Book Club")],
            )
            conn.executemany(
                "INSERT INTO ZWAPROFILEPUSHNAME VALUES (?, ?)",
                [(m_lid, "Alex Push"), (m_unmapped_lid, "Mystery Push")],
            )
            conn.executemany(
                "INSERT INTO ZWAGROUPMEMBER VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (1, 1, m_lid, tag_school, tag_school, 0, 1),
                    (2, 2, m_lid, None, tag_empty, 0, 1),
                    (3, 1, m_unmapped_lid, None, None, 0, 1),
                ],
            )
            conn.executemany(
                "INSERT INTO ZWAMESSAGE VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, NULL, ?)",
                [
                    (1, 1, "MSG-1", t0, 0, grp_a, 1, "CgQIARAB", 0, 0, "Hello", "15550100000@s.whatsapp.net"),
                    (2, 2, "MSG-2", t0 + 1, 0, grp_b, 2, "CgQIARAB", 0, 0, "Hi", "15550100000@s.whatsapp.net"),
                    (3, 1, "MSG-3", t0 + 2, 0, grp_a, 3, None, 0, 0, "Who am I", "15550100000@s.whatsapp.net"),
                ],
            )
            conn.commit()
            conn.close()

            ingest_from_decrypted_files(
                vault_dir, "s1", "S1", str(root), chat_db, man, plist_path, lid_db_path=lid_db
            )

            vconn = connect_vault(vault_dir, readonly=True)
            m_canon = "15550101001@s.whatsapp.net"
            try:
                # Mapped non-DM @lid is unified into canonical PN contact (no redundant @lid row).
                self.assertIsNone(
                    vconn.execute("SELECT 1 FROM contacts WHERE jid = ?", (m_lid,)).fetchone()
                )
                c_row = vconn.execute(
                    "SELECT display_name, push_name FROM contacts WHERE jid = ?", (m_canon,)
                ).fetchone()
                self.assertIsNotNone(c_row)
                self.assertIsNone(c_row["display_name"])
                self.assertEqual(c_row["push_name"], "Alex Push")

                gm_a = vconn.execute(
                    "SELECT display_name, member_tag FROM group_members WHERE chat_jid = ? AND member_jid = ?",
                    (grp_a, m_canon),
                ).fetchone()
                gm_b = vconn.execute(
                    "SELECT display_name, member_tag FROM group_members WHERE chat_jid = ? AND member_jid = ?",
                    (grp_b, m_canon),
                ).fetchone()
                gm_unmapped = vconn.execute(
                    "SELECT display_name, member_tag FROM group_members WHERE chat_jid = ? AND member_jid = ?",
                    (grp_a, m_unmapped_lid),
                ).fetchone()
                self.assertEqual(gm_a["member_tag"], "School Dad")
                self.assertIsNone(gm_b["member_tag"])
                self.assertIsNone(gm_unmapped["member_tag"])
                self.assertNotEqual(gm_unmapped["display_name"], m_unmapped_lid)
            finally:
                vconn.close()

            # Verify merge_vaults copies member_tag
            ingest_from_decrypted_files(
                vault_b, "s2", "S2", str(root), chat_db, man, plist_path, lid_db_path=lid_db
            )
            bconn = connect_vault(vault_b)
            bconn.execute("UPDATE group_members SET member_tag = NULL")
            bconn.commit()
            bconn.close()
            merge_vaults(vault_dir, vault_b)
            bconn = connect_vault(vault_b, readonly=True)
            merged_tag = bconn.execute(
                "SELECT member_tag FROM group_members WHERE chat_jid = ? AND member_jid = ?",
                (grp_a, m_canon),
            ).fetchone()[0]
            bconn.close()
            self.assertEqual(merged_tag, "School Dad")

    def test_refresh_vault_metadata_and_server_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))
            man = root / "man.sqlite"
            _make_manifest_db(man)

            t0 = 1767225600 - CORE_DATA_EPOCH
            grp_a = "15550109000-111@g.us"
            grp_b = "15550109000-222@g.us"
            m_tag_lid = "555001@lid"
            m_ab_lid = "555002@lid"
            m_raw_lid = "555003@lid"

            tag_school = _encode_member_tag("School Dad")
            poll_blob = _build_poll_receipt(
                question="Friday dinner?",
                options=["Pizza", "Sushi"],
                selectable_count=1,
                votes=[(m_ab_lid, 2000, [1], False)],
                my_vote=(None, True),
            )
            rx_blob = _build_reactions_receipt(
                [
                    ("RX1", m_tag_lid, "🔥", 1000, 0),
                    ("RX2", None, "❤️", 2000, 1),
                ]
            )

            chat_db = root / "chat.sqlite"
            conn = sqlite3.connect(str(chat_db))
            conn.executescript(
                """
                CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT);
                CREATE TABLE ZWAMESSAGE (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZSTANZAID TEXT,
                    ZMESSAGEDATE REAL, ZISFROMME INTEGER, ZFROMJID TEXT, ZGROUPMEMBER INTEGER,
                    ZPUSHNAME TEXT, ZMESSAGETYPE INTEGER, ZGROUPEVENTTYPE INTEGER, ZMEDIAITEM INTEGER,
                    ZSTARRED INTEGER, ZTEXT TEXT, ZMESSAGEINFO INTEGER, ZTOJID TEXT
                );
                CREATE TABLE ZWAMEDIAITEM (
                    Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT, ZTITLE TEXT,
                    ZVCARDNAME TEXT, ZVCARDSTRING TEXT, ZLATITUDE REAL, ZLONGITUDE REAL,
                    ZMOVIEDURATION INTEGER, ZMETADATA BLOB
                );
                CREATE TABLE ZWAMESSAGEINFO (Z_PK INTEGER PRIMARY KEY, ZRECEIPTINFO BLOB);
                CREATE TABLE ZWAGROUPMEMBER (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZMEMBERJID TEXT,
                    ZCONTACTNAME TEXT, ZFIRSTNAME TEXT, ZISADMIN INTEGER, ZISACTIVE INTEGER
                );
                CREATE TABLE ZWAPROFILEPUSHNAME (ZJID TEXT, ZPUSHNAME TEXT);
                """
            )
            conn.executemany(
                "INSERT INTO ZWACHATSESSION VALUES (?, ?, ?)",
                [(1, grp_a, "Group A"), (2, grp_b, "Group B")],
            )
            conn.executemany(
                "INSERT INTO ZWAPROFILEPUSHNAME VALUES (?, ?)",
                [(m_tag_lid, "Clean Push")],
            )
            conn.executemany(
                "INSERT INTO ZWAGROUPMEMBER VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (1, 1, m_tag_lid, None, tag_school, 0, 1),
                    (2, 2, m_tag_lid, None, None, 0, 1),
                    (3, 1, m_ab_lid, None, None, 0, 1),
                    (4, 1, m_raw_lid, None, None, 0, 1),
                ],
            )
            conn.executemany(
                "INSERT INTO ZWAMESSAGEINFO VALUES (?, ?)",
                [(10, poll_blob), (11, rx_blob)],
            )
            garbage_b64 = "CgQIARAB"
            conn.executemany(
                "INSERT INTO ZWAMESSAGE VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?, ?)",
                [
                    (1, 1, "POLL-1", t0, 1, None, None, None, 46, 0, None, 10, "15550100000@s.whatsapp.net"),
                    (2, 1, "MSG-RX", t0 + 5, 0, grp_a, 1, garbage_b64, 0, 0, "Check this out", 11, "15550100000@s.whatsapp.net"),
                    (3, 1, "MSG-RAW", t0 + 10, 0, grp_a, 4, None, 0, 0, "Anonymous msg", None, "15550100000@s.whatsapp.net"),
                ],
            )
            conn.commit()
            conn.close()

            ingest_from_decrypted_files(vault_dir, "s1", "S1", str(root), chat_db, man, plist_path)

            # Simulate legacy polluted state in vault.sqlite + existing media_sha256 & AddressBook name
            vconn = connect_vault(vault_dir)
            vconn.execute(
                "INSERT OR REPLACE INTO media_blobs VALUES ('deadbeef', 'jpg', 'image/jpeg', 12, 'ab/deadbeef.jpg', 's1')"
            )
            vconn.execute("UPDATE messages SET media_sha256 = 'deadbeef' WHERE stanza_id = 'MSG-RX'")
            vconn.execute(
                "UPDATE messages SET extra_json = NULL, text = NULL WHERE stanza_id = 'POLL-1'"
            )
            vconn.execute(
                "UPDATE messages SET extra_json = NULL, sender_name = ? WHERE stanza_id = 'MSG-RX'",
                ("School Dad",),
            )
            vconn.execute(
                "UPDATE messages SET sender_name = ? WHERE stanza_id = 'MSG-RAW'",
                (m_raw_lid,),
            )
            vconn.execute(
                "INSERT OR REPLACE INTO contacts (jid, display_name, push_name) VALUES (?, ?, ?)",
                (m_tag_lid, "School Dad", garbage_b64),
            )
            vconn.execute(
                "INSERT OR REPLACE INTO contacts (jid, display_name) VALUES (?, ?)",
                (m_ab_lid, "AddressBook Friend"),
            )
            vconn.execute(
                "INSERT OR REPLACE INTO contacts (jid, display_name, push_name) VALUES (?, ?, ?)",
                (m_raw_lid, None, garbage_b64),
            )
            vconn.execute(
                "UPDATE group_members SET display_name = ?, member_tag = NULL WHERE chat_jid = ? AND member_jid = ?",
                ("School Dad", grp_a, m_tag_lid),
            )
            vconn.execute(
                "UPDATE group_members SET display_name = ?, member_tag = NULL WHERE chat_jid = ? AND member_jid = ?",
                (m_raw_lid, grp_a, m_raw_lid),
            )
            vconn.commit()
            vconn.close()

            counts = refresh_vault_metadata_from_chatstorage(vault_dir, chat_db)
            self.assertEqual(counts["member_tags_updated"], 1)
            self.assertEqual(counts["contacts_cleaned"], 1)
            self.assertGreaterEqual(counts["group_members_cleaned"], 2)
            self.assertEqual(counts["push_names_updated"], 1)
            self.assertEqual(counts["push_names_cleaned"], 1)
            self.assertEqual(counts["polls_updated"], 1)
            self.assertEqual(counts["reactions_updated"], 1)
            self.assertEqual(counts["poll_texts_updated"], 1)

            # Verify DB state after refresh: media_sha256 & AddressBook preserved, tags/push_name cleaned
            vconn = connect_vault(vault_dir, readonly=True)
            try:
                ab_name = vconn.execute(
                    "SELECT display_name FROM contacts WHERE jid = ?", (m_ab_lid,)
                ).fetchone()[0]
                self.assertEqual(ab_name, "AddressBook Friend")

                tag_c = vconn.execute(
                    "SELECT display_name, push_name FROM contacts WHERE jid = ?", (m_tag_lid,)
                ).fetchone()
                self.assertIsNone(tag_c["display_name"])
                self.assertEqual(tag_c["push_name"], "Clean Push")

                gm_a_tag = vconn.execute(
                    "SELECT display_name, member_tag FROM group_members WHERE chat_jid = ? AND member_jid = ?",
                    (grp_a, m_tag_lid),
                ).fetchone()
                gm_b_tag = vconn.execute(
                    "SELECT member_tag FROM group_members WHERE chat_jid = ? AND member_jid = ?",
                    (grp_b, m_tag_lid),
                ).fetchone()
                self.assertIsNone(gm_a_tag["display_name"])
                self.assertEqual(gm_a_tag["member_tag"], "School Dad")
                self.assertIsNone(gm_b_tag["member_tag"])

                rx_sha = vconn.execute(
                    "SELECT media_sha256 FROM messages WHERE stanza_id = 'MSG-RX'"
                ).fetchone()[0]
                self.assertEqual(rx_sha, "deadbeef")
            finally:
                vconn.close()

            # Test _format_last_message_preview for msg_type=46
            self.assertEqual(
                _format_last_message_preview({"msg_type": 46, "text": "Friday dinner?", "is_from_me": 1}, "group"),
                "You: 📊 Friday dinner?",
            )
            self.assertEqual(
                _format_last_message_preview({"msg_type": 46, "text": "", "is_from_me": 0}, "dm"),
                "📊 Poll",
            )

            # Test server endpoints /api/chats/<jid>/info and /api/chats/<jid>/messages
            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                ga_enc = urllib.parse.quote(grp_a, safe="")
                gb_enc = urllib.parse.quote(grp_b, safe="")

                with urllib.request.urlopen(f"{base}/api/chats/{ga_enc}/info") as r:
                    info_a = json.loads(r.read())
                by_m = {m["member_jid"]: m for m in info_a["members"]}
                self.assertEqual(by_m[m_tag_lid]["display_name"], "~Clean Push")
                self.assertEqual(by_m[m_tag_lid]["member_tag"], "School Dad")
                self.assertTrue(by_m[m_tag_lid]["is_lid"])
                self.assertEqual(by_m[m_ab_lid]["display_name"], "AddressBook Friend")
                self.assertIsNone(by_m[m_ab_lid]["member_tag"])
                self.assertEqual(by_m[m_raw_lid]["display_name"], "WhatsApp Member")
                self.assertFalse(by_m[m_raw_lid]["display_name"].endswith("@lid"))

                with urllib.request.urlopen(f"{base}/api/chats/{gb_enc}/info") as r:
                    info_b = json.loads(r.read())
                by_mb = {m["member_jid"]: m for m in info_b["members"]}
                self.assertEqual(by_mb[m_tag_lid]["display_name"], "~Clean Push")
                self.assertIsNone(by_mb[m_tag_lid]["member_tag"])

                with urllib.request.urlopen(f"{base}/api/chats/{ga_enc}/messages") as r:
                    msgs = json.loads(r.read())["messages"]
                by_sid = {m["stanza_id"]: m for m in msgs}

                poll_msg = by_sid["POLL-1"]
                self.assertEqual(poll_msg["text"], "Friday dinner?")
                self.assertEqual(poll_msg["extra"]["poll"]["options"][0]["voter_names"], ["You"])
                self.assertEqual(poll_msg["extra"]["poll"]["options"][1]["voter_names"], ["AddressBook Friend"])

                rx_msg = by_sid["MSG-RX"]
                self.assertEqual(rx_msg["sender_name"], "~Clean Push")
                self.assertEqual(rx_msg["extra"]["reactions"][0]["sender_name"], "~Clean Push")
                self.assertEqual(rx_msg["extra"]["reactions"][1]["sender_name"], "You")
                self.assertEqual(
                    rx_msg["extra"]["reaction_groups"],
                    [
                        {"emoji": "🔥", "count": 1, "senders": ["~Clean Push"], "reacted_by_me": False},
                        {"emoji": "❤️", "count": 1, "senders": ["You"], "reacted_by_me": True},
                    ],
                )

                raw_msg = by_sid["MSG-RAW"]
                self.assertEqual(raw_msg["sender_name"], "WhatsApp Member")
                self.assertFalse(raw_msg["sender_name"].endswith("@lid"))
            finally:
                server.shutdown()
                server.server_close()

    def test_extract_chatstorage_lid_map_and_ambiguity(self) -> None:
        conn = sqlite3.connect(":memory:")
        conn.executescript(
            """
            CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZCONTACTIDENTIFIER TEXT);
            CREATE TABLE ZWAPROFILEPICTUREITEM (ZJID TEXT, ZPATH TEXT);
            """
        )
        conn.executemany(
            "INSERT INTO ZWACHATSESSION VALUES (?, ?, ?)",
            [
                # Both directions
                (1, "111001@lid", "15550101101@s.whatsapp.net"),
                (2, "15550101102@s.whatsapp.net", "222002@lid"),
                # Ambiguous 1-to-many @lid -> must be dropped
                (3, "333003@lid", "15550101104@s.whatsapp.net"),
                (4, "333003@lid", "15550101105@s.whatsapp.net"),
                # Group / non-pair ignored
                (5, "12345-678@g.us", "12345-678@g.us"),
            ],
        )
        conn.executemany(
            "INSERT INTO ZWAPROFILEPICTUREITEM VALUES (?, ?)",
            [
                # Valid phone-prefixed profile pic for unmapped @lid
                ("444004@lid", "Media/Profile/15550101103-1700000000"),
                # Must not overwrite ZWACHATSESSION or re-add ambiguous @lid
                ("111001@lid", "Media/Profile/15550101106-1700000000"),
                ("333003@lid", "Media/Profile/15550101104-1700000000"),
                # Short digits (<7) or same as lid ignored
                ("555005@lid", "Media/Profile/123-1700000000"),
                ("12345678@lid", "Media/Profile/12345678-1700000000"),
            ],
        )
        m = _extract_chatstorage_lid_map(conn)
        conn.close()
        self.assertEqual(
            m,
            {
                "111001@lid": "15550101101@s.whatsapp.net",
                "222002@lid": "15550101102@s.whatsapp.net",
                "444004@lid": "15550101103@s.whatsapp.net",
            },
        )

    def test_ingest_canonical_lid_unification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))
            man = root / "man.sqlite"
            _make_manifest_db(man)

            t0 = 1767225600 - CORE_DATA_EPOCH
            grp = "15550109000-111@g.us"
            p_lid = "900000000000001@lid"
            p_pn = "15550101101@s.whatsapp.net"
            dm_lid = "900000000000002@lid"
            dm_pn = "15550101107@s.whatsapp.net"

            tag_active = _encode_member_tag("Brother")
            tag_old = _encode_member_tag("OldTag")
            poll_blob = _build_poll_receipt(
                question="Dim sum?",
                options=["Yes", "No"],
                selectable_count=1,
                votes=[(p_lid, 2000, [0], False)],
            )
            rx_blob = _build_reactions_receipt([("RX1", p_lid, "👍", 1000, 0)])

            # Quote protobuf (field 5 stanza, field 6 sender, field 19 preview)
            quote_blob = _proto_bytes(5, b"M-PN") + _proto_bytes(6, p_lid.encode("utf-8")) + _proto_bytes(19, _proto_bytes(1, b"Hello"))

            chat_db = root / "chat.sqlite"
            conn = sqlite3.connect(str(chat_db))
            conn.executescript(
                """
                CREATE TABLE ZWACHATSESSION (
                    Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZCONTACTIDENTIFIER TEXT, ZPARTNERNAME TEXT
                );
                CREATE TABLE ZWAMESSAGE (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZSTANZAID TEXT,
                    ZMESSAGEDATE REAL, ZISFROMME INTEGER, ZFROMJID TEXT, ZGROUPMEMBER INTEGER,
                    ZPUSHNAME TEXT, ZMESSAGETYPE INTEGER, ZGROUPEVENTTYPE INTEGER, ZMEDIAITEM INTEGER,
                    ZSTARRED INTEGER, ZTEXT TEXT, ZMESSAGEINFO INTEGER, ZTOJID TEXT
                );
                CREATE TABLE ZWAMEDIAITEM (
                    Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT, ZTITLE TEXT,
                    ZVCARDNAME TEXT, ZVCARDSTRING TEXT, ZLATITUDE REAL, ZLONGITUDE REAL,
                    ZMOVIEDURATION INTEGER, ZMETADATA BLOB
                );
                CREATE TABLE ZWAMESSAGEINFO (Z_PK INTEGER PRIMARY KEY, ZRECEIPTINFO BLOB);
                CREATE TABLE ZWAGROUPINFO (
                    ZCHATSESSION INTEGER, ZCREATIONDATE REAL, ZCREATORJID TEXT, ZOWNERJID TEXT, ZPICTUREPATH TEXT
                );
                CREATE TABLE ZWAGROUPMEMBER (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZMEMBERJID TEXT,
                    ZCONTACTNAME TEXT, ZFIRSTNAME TEXT, ZISADMIN INTEGER, ZISACTIVE INTEGER
                );
                CREATE TABLE ZWAPROFILEPUSHNAME (ZJID TEXT, ZPUSHNAME TEXT);
                """
            )
            conn.executemany(
                "INSERT INTO ZWACHATSESSION VALUES (?, ?, ?, ?)",
                [
                    (1, grp, None, "Family"),
                    (2, dm_lid, dm_pn, "Sam Rivera"),
                    # PN session with ZCONTACTIDENTIFIER linking p_lid -> p_pn (p_lid is not a chat_jid)
                    (3, p_pn, p_lid, "Alex Chen"),
                ],
            )
            conn.execute(
                "INSERT INTO ZWAGROUPINFO VALUES (?, ?, ?, ?, NULL)",
                (1, t0, p_lid, p_lid),
            )
            conn.executemany(
                "INSERT INTO ZWAPROFILEPUSHNAME VALUES (?, ?)",
                [(p_lid, "Jordan Park")],
            )
            # Split group members: inactive PN row + active LID row with tag
            conn.executemany(
                "INSERT INTO ZWAGROUPMEMBER VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (1, 1, p_pn, "Alex Chen", tag_old, 1, 0),
                    (2, 1, p_lid, None, tag_active, 0, 1),
                    (3, 1, dm_lid, None, None, 0, 1),
                ],
            )
            conn.executemany(
                "INSERT INTO ZWAMEDIAITEM (Z_PK, ZMETADATA) VALUES (?, ?)",
                [(1, quote_blob)],
            )
            conn.executemany(
                "INSERT INTO ZWAMESSAGEINFO VALUES (?, ?)",
                [(10, poll_blob), (11, rx_blob)],
            )
            conn.executemany(
                "INSERT INTO ZWAMESSAGE VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (1, 1, "M-PN", t0, 0, grp, 1, None, 0, 0, None, 0, "From PN", None, "15550100000@s.whatsapp.net"),
                    (2, 1, "M-LID", t0 + 1, 0, grp, 2, None, 0, 0, 1, 0, "From LID", 11, "15550100000@s.whatsapp.net"),
                    (3, 1, "POLL-1", t0 + 2, 1, None, None, None, 46, 0, None, 0, None, 10, "15550100000@s.whatsapp.net"),
                    (4, 2, "DM-1", t0 + 3, 0, dm_lid, None, None, 0, 0, None, 0, "Hey!", None, "15550100000@s.whatsapp.net"),
                ],
            )
            conn.commit()
            conn.close()

            ingest_from_decrypted_files(vault_dir, "s1", "S1", str(root), chat_db, man, plist_path)

            vconn = connect_vault(vault_dir, readonly=True)
            try:
                # 1. No non-DM @lid contact left; DM @lid contact is synced with PN contact
                self.assertIsNone(vconn.execute("SELECT 1 FROM contacts WHERE jid = ?", (p_lid,)).fetchone())
                c_pn = vconn.execute("SELECT display_name, push_name FROM contacts WHERE jid = ?", (p_pn,)).fetchone()
                self.assertEqual(c_pn["display_name"], "Alex Chen")
                self.assertEqual(c_pn["push_name"], "Jordan Park")
                self.assertIsNotNone(vconn.execute("SELECT 1 FROM contacts WHERE jid = ?", (dm_lid,)).fetchone())

                # 2. Group has 2 unified members (not 3), active=1, admin=1, active tag preferred
                gms = vconn.execute(
                    "SELECT member_jid, member_tag, is_admin, is_active FROM group_members WHERE chat_jid = ?",
                    (grp,),
                ).fetchall()
                by_m = {r["member_jid"]: dict(r) for r in gms}
                self.assertEqual(set(by_m.keys()), {p_pn, dm_pn})
                self.assertEqual(by_m[p_pn]["is_admin"], 1)
                self.assertEqual(by_m[p_pn]["is_active"], 1)
                self.assertEqual(by_m[p_pn]["member_tag"], "Brother")

                # 3. creator_jid, owner_jid, sender_jid, quoted_sender_jid, poll & reactions all canonicalized
                chat_row = vconn.execute("SELECT creator_jid, owner_jid FROM chats WHERE chat_jid = ?", (grp,)).fetchone()
                self.assertEqual(chat_row["creator_jid"], p_pn)
                self.assertEqual(chat_row["owner_jid"], p_pn)

                msg_lid = vconn.execute(
                    "SELECT sender_jid, quoted_sender_jid, extra_json FROM messages WHERE stanza_id = 'M-LID'"
                ).fetchone()
                self.assertEqual(msg_lid["sender_jid"], p_pn)
                self.assertEqual(msg_lid["quoted_sender_jid"], p_pn)
                self.assertEqual(json.loads(msg_lid["extra_json"])["reactions"][0]["sender_jid"], p_pn)

                poll_row = vconn.execute("SELECT extra_json FROM messages WHERE stanza_id = 'POLL-1'").fetchone()
                self.assertEqual(json.loads(poll_row["extra_json"])["poll"]["options"][0]["voters"], [p_pn])
            finally:
                vconn.close()

            # 4. Server /api/chats/<grp>/info shows 1 unified row for Alex Chen with combined count = 2
            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                grp_enc = urllib.parse.quote(grp, safe="")
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/chats/{grp_enc}/info") as r:
                    info = json.loads(r.read())
                member_rows = [m for m in info["members"] if m["member_jid"] == p_pn]
                self.assertEqual(len(member_rows), 1)
                self.assertEqual(member_rows[0]["display_name"], "Alex Chen")
                self.assertEqual(member_rows[0]["push_name"], "Jordan Park")
                self.assertEqual(member_rows[0]["message_count"], 2)
                self.assertEqual(member_rows[0]["member_tag"], "Brother")
            finally:
                server.shutdown()
                server.server_close()

    def test_refresh_canonicalizes_split_vault_preserving_media(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))
            man = root / "man.sqlite"
            _make_manifest_db(man)

            t0 = 1767225600 - CORE_DATA_EPOCH
            grp = "15550109000-222@g.us"
            p_lid = "900000000000001@lid"
            p_pn = "15550101101@s.whatsapp.net"
            dm_lid = "900000000000002@lid"
            dm_pn = "15550101107@s.whatsapp.net"

            tag_active = _encode_member_tag("Bro")
            poll_blob = _build_poll_receipt(
                question="Tea?",
                options=["Oolong", "Green"],
                selectable_count=1,
                votes=[(p_lid, 2000, [0], False)],
            )
            rx_blob = _build_reactions_receipt([("RX1", p_lid, "❤️", 1000, 0)])

            # First build ChatStorage WITHOUT ZCONTACTIDENTIFIER so initial ingest leaves split @lid rows
            chat_db = root / "chat.sqlite"
            conn = sqlite3.connect(str(chat_db))
            conn.executescript(
                """
                CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT);
                CREATE TABLE ZWAMESSAGE (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZSTANZAID TEXT,
                    ZMESSAGEDATE REAL, ZISFROMME INTEGER, ZFROMJID TEXT, ZGROUPMEMBER INTEGER,
                    ZPUSHNAME TEXT, ZMESSAGETYPE INTEGER, ZGROUPEVENTTYPE INTEGER, ZMEDIAITEM INTEGER,
                    ZSTARRED INTEGER, ZTEXT TEXT, ZMESSAGEINFO INTEGER, ZTOJID TEXT
                );
                CREATE TABLE ZWAMEDIAITEM (
                    Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT, ZTITLE TEXT,
                    ZVCARDNAME TEXT, ZVCARDSTRING TEXT, ZLATITUDE REAL, ZLONGITUDE REAL,
                    ZMOVIEDURATION INTEGER, ZMETADATA BLOB
                );
                CREATE TABLE ZWAMESSAGEINFO (Z_PK INTEGER PRIMARY KEY, ZRECEIPTINFO BLOB);
                CREATE TABLE ZWAGROUPINFO (
                    ZCHATSESSION INTEGER, ZCREATIONDATE REAL, ZCREATORJID TEXT, ZOWNERJID TEXT, ZPICTUREPATH TEXT
                );
                CREATE TABLE ZWAGROUPMEMBER (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZMEMBERJID TEXT,
                    ZCONTACTNAME TEXT, ZFIRSTNAME TEXT, ZISADMIN INTEGER, ZISACTIVE INTEGER
                );
                CREATE TABLE ZWAPROFILEPUSHNAME (ZJID TEXT, ZPUSHNAME TEXT);
                """
            )
            conn.executemany(
                "INSERT INTO ZWACHATSESSION VALUES (?, ?, ?)",
                [(1, grp, "Family"), (2, dm_lid, "Sam Rivera")],
            )
            conn.execute("INSERT INTO ZWAGROUPINFO VALUES (1, ?, ?, NULL, NULL)", (t0, p_lid))
            conn.execute("INSERT INTO ZWAPROFILEPUSHNAME VALUES (?, ?)", (p_lid, "Jordan Park"))
            conn.executemany(
                "INSERT INTO ZWAGROUPMEMBER VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (1, 1, p_pn, "Alex Chen", None, 1, 0),
                    (2, 1, p_lid, None, tag_active, 0, 1),
                ],
            )
            conn.executemany("INSERT INTO ZWAMESSAGEINFO VALUES (?, ?)", [(10, poll_blob), (11, rx_blob)])
            conn.executemany(
                "INSERT INTO ZWAMESSAGE VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?, ?)",
                [
                    (1, 1, "M-PN", t0, 0, grp, 1, None, 0, 0, "PN msg", None, "15550100000@s.whatsapp.net"),
                    (2, 1, "M-LID", t0 + 1, 0, grp, 2, None, 0, 0, "LID msg", 11, "15550100000@s.whatsapp.net"),
                    (3, 1, "POLL-1", t0 + 2, 1, None, None, None, 46, 0, None, 10, "15550100000@s.whatsapp.net"),
                ],
            )
            conn.commit()
            ingest_from_decrypted_files(vault_dir, "s1", "S1", str(root), chat_db, man, plist_path)

            # Seed media blob and verify split state before refresh
            vconn = connect_vault(vault_dir)
            vconn.execute(
                "INSERT OR REPLACE INTO media_blobs VALUES ('cafe1234', 'jpg', 'image/jpeg', 42, 'ca/cafe1234.jpg', 's1')"
            )
            vconn.execute("UPDATE messages SET media_sha256 = 'cafe1234' WHERE stanza_id = 'M-LID'")
            vconn.execute("UPDATE messages SET sender_name = ? WHERE stanza_id = 'M-LID'", (p_lid,))
            vconn.execute("UPDATE contacts SET about_text = 'Bio from LID' WHERE jid = ?", (p_lid,))
            vconn.commit()
            self.assertEqual(
                vconn.execute("SELECT COUNT(*) FROM group_members WHERE chat_jid = ?", (grp,)).fetchone()[0],
                2,
            )
            vconn.close()

            # Now add ZCONTACTIDENTIFIER mappings to ChatStorage and run non-destructive refresh
            conn.execute("ALTER TABLE ZWACHATSESSION ADD COLUMN ZCONTACTIDENTIFIER TEXT")
            conn.execute("INSERT INTO ZWACHATSESSION VALUES (3, ?, 'Alex Chen', ?)", (p_lid, p_pn))
            conn.execute("UPDATE ZWACHATSESSION SET ZCONTACTIDENTIFIER = ? WHERE Z_PK = 2", (dm_pn,))
            conn.commit()
            conn.close()

            stats = refresh_vault_metadata_from_chatstorage(vault_dir, chat_db)
            self.assertEqual(stats["lid_map_size"], 2)
            self.assertEqual(stats["contacts_merged"], 2)
            self.assertEqual(stats["group_members_merged"], 1)
            self.assertEqual(stats["messages_sender_canonicalized"], 1)
            self.assertEqual(stats["extra_json_canonicalized"], 2)

            vconn = connect_vault(vault_dir, readonly=True)
            try:
                # Non-DM @lid removed; DM @lid kept & synced; PN contact has merged about/push/display
                self.assertIsNone(vconn.execute("SELECT 1 FROM contacts WHERE jid = ?", (p_lid,)).fetchone())
                self.assertIsNotNone(vconn.execute("SELECT 1 FROM contacts WHERE jid = ?", (dm_lid,)).fetchone())
                c_pn = vconn.execute(
                    "SELECT display_name, push_name, about_text FROM contacts WHERE jid = ?",
                    (p_pn,),
                ).fetchone()
                self.assertEqual(c_pn["display_name"], "Alex Chen")
                self.assertEqual(c_pn["push_name"], "Jordan Park")
                self.assertEqual(c_pn["about_text"], "Bio from LID")

                # Single unified group_members row with preserved tag and MAX(admin/active)
                gms = vconn.execute(
                    "SELECT member_jid, member_tag, is_admin, is_active FROM group_members WHERE chat_jid = ?",
                    (grp,),
                ).fetchall()
                self.assertEqual(len(gms), 1)
                self.assertEqual(gms[0]["member_jid"], p_pn)
                self.assertEqual(gms[0]["member_tag"], "Bro")
                self.assertEqual(gms[0]["is_admin"], 1)
                self.assertEqual(gms[0]["is_active"], 1)

                # media_sha256 & media_blobs untouched; sender_jid & sender_name & extra_json clean
                m_lid = vconn.execute(
                    "SELECT sender_jid, sender_name, media_sha256, extra_json FROM messages WHERE stanza_id = 'M-LID'"
                ).fetchone()
                self.assertEqual(m_lid["sender_jid"], p_pn)
                self.assertEqual(m_lid["sender_name"], "Alex Chen")
                self.assertEqual(m_lid["media_sha256"], "cafe1234")
                self.assertEqual(json.loads(m_lid["extra_json"])["reactions"][0]["sender_jid"], p_pn)

                self.assertEqual(
                    vconn.execute("SELECT creator_jid FROM chats WHERE chat_jid = ?", (grp,)).fetchone()[0],
                    p_pn,
                )
            finally:
                vconn.close()

    def test_zpushname_protobuf_blobs_ignored_on_ingest_and_cleaned_on_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))
            man = root / "man.sqlite"
            _make_manifest_db(man)

            t0 = 1767225600 - CORE_DATA_EPOCH
            dm_jid = "15550101108@s.whatsapp.net"
            dm_lid = "900000000000003@lid"
            no_name_jid = "15550101109@s.whatsapp.net"
            grp = "15550109000-333@g.us"

            chat_db = root / "chat.sqlite"
            conn = sqlite3.connect(str(chat_db))
            conn.executescript(
                """
                CREATE TABLE ZWACHATSESSION (
                    Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT, ZCONTACTIDENTIFIER TEXT
                );
                CREATE TABLE ZWAMESSAGE (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZSTANZAID TEXT,
                    ZMESSAGEDATE REAL, ZISFROMME INTEGER, ZFROMJID TEXT, ZGROUPMEMBER INTEGER,
                    ZPUSHNAME TEXT, ZMESSAGETYPE INTEGER, ZGROUPEVENTTYPE INTEGER, ZMEDIAITEM INTEGER,
                    ZSTARRED INTEGER, ZTEXT TEXT, ZMESSAGEINFO INTEGER, ZTOJID TEXT
                );
                CREATE TABLE ZWAMEDIAITEM (
                    Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT, ZTITLE TEXT,
                    ZVCARDNAME TEXT, ZVCARDSTRING TEXT, ZLATITUDE REAL, ZLONGITUDE REAL,
                    ZMOVIEDURATION INTEGER, ZMETADATA BLOB
                );
                CREATE TABLE ZWAMESSAGEINFO (Z_PK INTEGER PRIMARY KEY, ZRECEIPTINFO BLOB);
                CREATE TABLE ZWAGROUPINFO (
                    ZCHATSESSION INTEGER, ZCREATIONDATE REAL, ZCREATORJID TEXT, ZOWNERJID TEXT, ZPICTUREPATH TEXT
                );
                CREATE TABLE ZWAGROUPMEMBER (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZMEMBERJID TEXT,
                    ZCONTACTNAME TEXT, ZFIRSTNAME TEXT, ZISADMIN INTEGER, ZISACTIVE INTEGER
                );
                CREATE TABLE ZWAPROFILEPUSHNAME (ZJID TEXT, ZPUSHNAME TEXT);
                """
            )
            conn.executemany(
                "INSERT INTO ZWACHATSESSION VALUES (?, ?, ?, ?)",
                [
                    (1, dm_jid, "+15550101108", dm_lid),
                    (2, no_name_jid, "+15550101109", None),
                    (3, grp, "Tea Club", None),
                ],
            )
            conn.execute("INSERT INTO ZWAPROFILEPUSHNAME VALUES (?, ?)", (dm_lid, "Maya Lin"))
            conn.executemany(
                "INSERT INTO ZWAGROUPMEMBER VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (1, 3, dm_jid, None, None, 0, 1),
                    (2, 3, no_name_jid, None, None, 0, 1),
                ],
            )
            conn.executemany(
                "INSERT INTO ZWAMESSAGE VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, NULL, ?)",
                [
                    (1, 1, "DM-1", t0, 0, dm_jid, None, "CKjl1I4G", 0, 0, "hello matcha", "15550100000@s.whatsapp.net"),
                    (2, 2, "DM-2", t0 + 1, 0, no_name_jid, None, "IAA=", 0, 0, "hello hojicha", "15550100000@s.whatsapp.net"),
                    (3, 3, "GRP-1", t0 + 2, 0, grp, 1, "CKjl1I4G", 0, 0, "group matcha", "15550100000@s.whatsapp.net"),
                    (4, 3, "GRP-2", t0 + 3, 0, grp, 2, "CLmV2JEG", 0, 0, "group hojicha", "15550100000@s.whatsapp.net"),
                ],
            )
            conn.commit()
            conn.close()

            # (a) Fresh ingest ignores ZWAMESSAGE.ZPUSHNAME protobuf blobs
            ingest_from_decrypted_files(vault_dir, "s1", "S1", str(root), chat_db, man, plist_path)

            vconn = connect_vault(vault_dir, readonly=True)
            try:
                self.assertEqual(
                    vconn.execute("SELECT display_name FROM chats WHERE chat_jid = ?", (dm_jid,)).fetchone()[0],
                    "Maya Lin",
                )
                self.assertEqual(
                    vconn.execute("SELECT sender_name FROM messages WHERE stanza_id = 'DM-1'").fetchone()[0],
                    "Maya Lin",
                )
                self.assertEqual(
                    vconn.execute("SELECT sender_name FROM messages WHERE stanza_id = 'GRP-1'").fetchone()[0],
                    "Maya Lin",
                )
                self.assertEqual(
                    vconn.execute("SELECT sender_name FROM messages WHERE stanza_id = 'GRP-2'").fetchone()[0],
                    "+15550101109",
                )
                self.assertEqual(
                    vconn.execute(
                        "SELECT COUNT(*) FROM messages WHERE sender_name IN ('CKjl1I4G', 'IAA=', 'CLmV2JEG')"
                    ).fetchone()[0],
                    0,
                )
            finally:
                vconn.close()

            # (b) Simulate legacy poisoned vault + media_blobs, then run refresh_vault_metadata_from_chatstorage
            vconn = connect_vault(vault_dir)
            vconn.execute(
                "INSERT OR REPLACE INTO media_blobs VALUES ('deadbeef', 'jpg', 'image/jpeg', 99, 'de/deadbeef.jpg', 's1')"
            )
            vconn.execute("UPDATE messages SET media_sha256 = 'deadbeef' WHERE stanza_id = 'DM-1'")
            vconn.execute("UPDATE chats SET display_name = 'CKjl1I4G' WHERE chat_jid = ?", (dm_jid,))
            vconn.execute("UPDATE chats SET display_name = 'IAA=' WHERE chat_jid = ?", (no_name_jid,))
            vconn.execute("UPDATE messages SET sender_name = 'CKjl1I4G' WHERE stanza_id IN ('DM-1', 'GRP-1')")
            vconn.execute("UPDATE messages SET sender_name = 'CLmV2JEG' WHERE stanza_id = 'GRP-2'")
            vconn.commit()
            vconn.close()

            stats = refresh_vault_metadata_from_chatstorage(vault_dir, chat_db)
            self.assertEqual(stats["chats_cleaned"], 2)
            self.assertEqual(stats["messages_sender_names_cleaned"], 3)

            vconn = connect_vault(vault_dir, readonly=True)
            try:
                self.assertEqual(
                    vconn.execute("SELECT display_name FROM chats WHERE chat_jid = ?", (dm_jid,)).fetchone()[0],
                    "Maya Lin",
                )
                self.assertEqual(
                    vconn.execute("SELECT display_name FROM chats WHERE chat_jid = ?", (no_name_jid,)).fetchone()[0],
                    "+15550101109",
                )
                m1 = vconn.execute(
                    "SELECT sender_name, media_sha256 FROM messages WHERE stanza_id = 'DM-1'"
                ).fetchone()
                self.assertEqual(m1["sender_name"], "Maya Lin")
                self.assertEqual(m1["media_sha256"], "deadbeef")
                self.assertEqual(
                    vconn.execute("SELECT sender_name FROM messages WHERE stanza_id = 'GRP-1'").fetchone()[0],
                    "Maya Lin",
                )
                self.assertIsNone(
                    vconn.execute("SELECT sender_name FROM messages WHERE stanza_id = 'GRP-2'").fetchone()[0]
                )
                self.assertEqual(
                    vconn.execute("SELECT COUNT(*) FROM media_blobs WHERE sha256 = 'deadbeef'").fetchone()[0],
                    1,
                )
            finally:
                vconn.close()

            # Verify server endpoints resolve contacts cleanly and never leak blobs
            vconn = connect_vault(vault_dir)
            vconn.execute("UPDATE messages SET sender_name = 'CKjl1I4G' WHERE stanza_id = 'GRP-1'")
            vconn.commit()
            vconn.close()
            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                grp_enc = urllib.parse.quote(grp, safe="")
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/chats/{grp_enc}/messages") as r:
                    msgs_payload = json.loads(r.read())
                by_stanza = {m["stanza_id"]: m for m in msgs_payload["messages"]}
                self.assertEqual(by_stanza["GRP-1"]["sender_name"], "~Maya Lin")
                self.assertEqual(by_stanza["GRP-2"]["sender_name"], "+15550101109")

                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/search?q=matcha") as r:
                    search_payload = json.loads(r.read())
                for item in search_payload["results"]:
                    self.assertEqual(item["sender_name"], "~Maya Lin")

                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/chats") as r:
                    chats_payload = json.loads(r.read())
                grp_chat = next(c for c in chats_payload["chats"] if c["chat_jid"] == grp)
                self.assertEqual(grp_chat["last_message_preview"], "+15550101109: group hojicha")
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
