"""Unit tests for lid_mappings SSOT, @mention resolution/rendering, and ghost-bubble hiding."""

from __future__ import annotations

import json
import plistlib
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from pathlib import Path

from wa_vault.ingest import (
    CORE_DATA_EPOCH,
    _canonicalize_extra_obj,
    ingest_from_decrypted_files,
    refresh_vault_metadata_from_chatstorage,
)
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import WEB_DIR, create_server, resolve_mentions_for_batch


def _create_min_manifest_files(root: Path) -> tuple[Path, Path]:
    manifest_plist = root / "Manifest.plist"
    manifest_plist.write_bytes(plistlib.dumps({"IsEncrypted": False}))
    manifest_db = root / "Manifest.db"
    conn = sqlite3.connect(str(manifest_db))
    conn.execute(
        "CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"
    )
    conn.commit()
    conn.close()
    return manifest_db, manifest_plist


def _create_min_lid_db(path: Path, mappings: list[tuple[str, str]]) -> None:
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE ZWAZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER TEXT, ZPHONENUMBER TEXT)"
    )
    for idx, (lid_digits, pn_digits) in enumerate(mappings, start=1):
        conn.execute(
            "INSERT INTO ZWAZACCOUNT (Z_PK, ZIDENTIFIER, ZPHONENUMBER) VALUES (?, ?, ?)",
            (idx, f"{lid_digits}@lid", f"{pn_digits}@s.whatsapp.net"),
        )
    conn.commit()
    conn.close()


def _create_min_chatstorage(
    path: Path,
    chat_jid: str,
    chat_name: str,
    messages: list[tuple[str, int, str | None, str | None]],
    *,
    sender_lid: str | None = None,
    sender_pn: str | None = None,
) -> None:
    conn = sqlite3.connect(str(path))
    conn.executescript(
        """
        CREATE TABLE ZWACHATSESSION (
            Z_PK INTEGER PRIMARY KEY,
            ZCONTACTJID TEXT,
            ZPARTNERNAME TEXT,
            ZLASTMESSAGETEXT TEXT,
            ZLASTMESSAGEDATE REAL,
            ZSESSIONTYPE INTEGER
        );
        CREATE TABLE ZWAMESSAGE (
            Z_PK INTEGER PRIMARY KEY,
            ZCHATSESSION INTEGER,
            ZSTANZAID TEXT,
            ZMESSAGEDATE REAL,
            ZISFROMME INTEGER,
            ZFROMJID TEXT,
            ZTOJID TEXT,
            ZMESSAGETYPE INTEGER,
            ZGROUPEVENTTYPE INTEGER,
            ZTEXT TEXT,
            ZMEDIAITEM INTEGER,
            ZMESSAGEINFO INTEGER,
            ZSTARRED INTEGER,
            ZPUSHNAME TEXT
        );
        CREATE TABLE ZWAMEDIAITEM (
            Z_PK INTEGER PRIMARY KEY,
            ZMEDIALOCALPATH TEXT,
            ZMEDIAURL TEXT,
            ZVCARDNAME TEXT,
            ZVCARDSTRING TEXT,
            ZFILESIZE INTEGER,
            ZMOVIEDURATION INTEGER,
            ZLATITUDE REAL,
            ZLONGITUDE REAL,
            ZTITLE TEXT,
            ZMETADATA BLOB
        );
        CREATE TABLE ZWAMESSAGEINFO (
            Z_PK INTEGER PRIMARY KEY,
            ZRECEIPTINFO BLOB
        );
        CREATE TABLE ZWAGROUPMEMBER (
            Z_PK INTEGER PRIMARY KEY,
            ZCHATSESSION INTEGER,
            ZMEMBERJID TEXT,
            ZCONTACTNAME TEXT,
            ZFIRSTNAME TEXT,
            ZISADMIN INTEGER,
            ZISACTIVE INTEGER
        );
        CREATE TABLE ZWAPROFILEPUSHNAME (
            Z_PK INTEGER PRIMARY KEY,
            ZJID TEXT,
            ZPUSHNAME TEXT
        );
        """
    )
    conn.execute(
        "INSERT INTO ZWACHATSESSION (Z_PK, ZCONTACTJID, ZPARTNERNAME, ZSESSIONTYPE) VALUES (1, ?, ?, 1)",
        (chat_jid, chat_name),
    )
    if sender_lid:
        conn.execute(
            "INSERT INTO ZWAGROUPMEMBER (Z_PK, ZCHATSESSION, ZMEMBERJID, ZCONTACTNAME, ZISADMIN, ZISACTIVE) "
            "VALUES (1, 1, ?, 'Sender One', 0, 1)",
            (sender_lid,),
        )
    if sender_pn:
        conn.execute(
            "INSERT INTO ZWAPROFILEPUSHNAME (Z_PK, ZJID, ZPUSHNAME) VALUES (1, ?, 'Sender One')",
            (sender_pn,),
        )
    base_date = 1700000000.0 - CORE_DATA_EPOCH
    for idx, (stanza_id, msg_type, text, from_jid) in enumerate(messages, start=1):
        conn.execute(
            "INSERT INTO ZWAMESSAGE (Z_PK, ZCHATSESSION, ZSTANZAID, ZMESSAGEDATE, ZISFROMME, ZFROMJID, ZMESSAGETYPE, ZTEXT) "
            "VALUES (?, 1, ?, ?, 0, ?, ?, ?)",
            (idx, stanza_id, base_date + idx * 10, from_jid, msg_type, text),
        )
    conn.commit()
    conn.close()


def _run_render_rich_text_in_node(cases: list[tuple[str, dict[str, str] | None]]) -> list[str]:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node executable not available")
    app_js = str(WEB_DIR / "app.js")
    script = (
        "const { renderRichText } = require(process.argv[1]);\n"
        "const cases = JSON.parse(process.argv[2]);\n"
        "process.stdout.write(JSON.stringify(cases.map(([t, m]) => renderRichText(t, m))));\n"
    )
    res = subprocess.run(
        [node, "-e", script, app_js, json.dumps(cases)],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(res.stdout)


class MentionsAndGhostBubblesTests(unittest.TestCase):
    def test_lid_mappings_persisted_on_ingest_and_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            manifest_db, manifest_plist = _create_min_manifest_files(root)
            lid_db = root / "LID.sqlite"
            _create_min_lid_db(lid_db, [("100000001", "15550100001")])
            chat_db = root / "ChatStorage.sqlite"
            _create_min_chatstorage(
                chat_db,
                "120363000000000001@g.us",
                "Test Group",
                [("S-1", 0, "Hi @100000001", "100000001@lid")],
                sender_lid="100000001@lid",
                sender_pn="15550100001@s.whatsapp.net",
            )

            ingest_from_decrypted_files(
                vault_dir=vault_dir,
                source_id="src-1",
                label="Backup 1",
                source_uri="file:///tmp/b1",
                chat_db_path=chat_db,
                manifest_db_path=manifest_db,
                manifest_plist_path=manifest_plist,
                lid_db_path=lid_db,
            )

            conn = connect_vault(vault_dir, readonly=True)
            try:
                rows = conn.execute(
                    "SELECT lid_jid, canonical_jid FROM lid_mappings"
                ).fetchall()
                self.assertEqual(
                    [(r["lid_jid"], r["canonical_jid"]) for r in rows],
                    [("100000001@lid", "15550100001@s.whatsapp.net")],
                )
            finally:
                conn.close()

            # Simulate an older vault with an @lid contact row merged & deleted on refresh
            vconn = connect_vault(vault_dir)
            try:
                vconn.execute("DELETE FROM lid_mappings")
                vconn.execute(
                    "INSERT OR REPLACE INTO contacts (jid, display_name) VALUES (?, ?)",
                    ("200000002@lid", "Member Two"),
                )
                vconn.commit()
            finally:
                vconn.close()

            _create_min_lid_db(
                lid_db,
                [("100000001", "15550100001"), ("200000002", "15550100002")],
            )
            refresh_vault_metadata_from_chatstorage(vault_dir, chat_db, lid_db_path=lid_db)

            conn = connect_vault(vault_dir, readonly=True)
            try:
                # Merged @lid contact row was deleted, but lid_mappings preserved it
                self.assertIsNone(
                    conn.execute(
                        "SELECT 1 FROM contacts WHERE jid = '200000002@lid'"
                    ).fetchone()
                )
                self.assertIsNotNone(
                    conn.execute(
                        "SELECT 1 FROM contacts WHERE jid = '15550100002@s.whatsapp.net'"
                    ).fetchone()
                )
                mapped = {
                    r["lid_jid"]: r["canonical_jid"]
                    for r in conn.execute("SELECT lid_jid, canonical_jid FROM lid_mappings").fetchall()
                }
                self.assertEqual(mapped.get("200000002@lid"), "15550100002@s.whatsapp.net")
            finally:
                conn.close()

    def test_mention_resolution_precedence_and_missing_lid_mappings_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_dir = Path(tmp) / "vault"
            init_vault_db(vault_dir)
            chat_jid = "120363000000000002@g.us"
            conn = connect_vault(vault_dir)
            try:
                conn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type) VALUES (?, 'Group A', 'group')",
                    (chat_jid,),
                )
                # 1. lid_mappings -> canonical contact
                conn.execute(
                    "INSERT INTO lid_mappings (lid_jid, canonical_jid) VALUES ('111111111@lid', '15550101111@s.whatsapp.net')"
                )
                conn.execute(
                    "INSERT INTO contacts (jid, display_name, push_name, phone_number) VALUES ('15550101111@s.whatsapp.net', 'Mapped Contact', 'MP', '+15550101111')"
                )
                # 2. contacts for <d>@s.whatsapp.net (push_name fallback -> ~Push)
                conn.execute(
                    "INSERT INTO contacts (jid, display_name, push_name, phone_number) VALUES ('222222222@s.whatsapp.net', NULL, 'PN User', '+222222222')"
                )
                # 3. contacts for <d>@lid
                conn.execute(
                    "INSERT INTO contacts (jid, display_name, push_name, phone_number) VALUES ('333333333@lid', 'Direct Lid', NULL, NULL)"
                )
                # 4. group_members.display_name (contact has only digits phone or raw lid)
                conn.execute(
                    "INSERT INTO contacts (jid, display_name, push_name, phone_number) VALUES ('444444444@lid', '444444444@lid', NULL, NULL)"
                )
                conn.execute(
                    "INSERT INTO group_members (chat_jid, member_jid, display_name) VALUES (?, '444444444@lid', 'Roster Name')",
                    (chat_jid,),
                )
                # 5. contacts.phone_number formatted cleanly when contact row exists and unnamed
                conn.execute(
                    "INSERT INTO contacts (jid, display_name, push_name, phone_number) VALUES ('555555555@s.whatsapp.net', NULL, NULL, '15550105555')"
                )
                # 6. group_members raw @lid rejected, absent @lid not fabricated
                conn.execute(
                    "INSERT INTO group_members (chat_jid, member_jid, display_name) VALUES (?, '666666666@lid', '666666666@lid')",
                    (chat_jid,),
                )
                conn.commit()

                res = resolve_mentions_for_batch(
                    conn,
                    [
                        (
                            chat_jid,
                            [
                                "@111111111 @222222222 @333333333 @444444444 @555555555 @666666666 @777777777",
                                "https://example.com/@888888888 user@999999999",
                            ],
                        )
                    ],
                )
                self.assertEqual(
                    res,
                    [
                        {
                            "111111111": "Mapped Contact",
                            "222222222": "~PN User",
                            "333333333": "Direct Lid",
                            "444444444": "Roster Name",
                            "555555555": "+15550105555",
                        }
                    ],
                )

                # Older vault without lid_mappings table must be tolerated cleanly
                conn.execute("DROP TABLE lid_mappings")
                conn.commit()
                res_legacy = resolve_mentions_for_batch(
                    conn,
                    [(chat_jid, ["@333333333 @111111111"])],
                )
                self.assertEqual(res_legacy, [{"333333333": "Direct Lid"}])
            finally:
                conn.close()

    def test_render_rich_text_xss_and_url_safety(self) -> None:
        node = shutil.which("node")
        if node:
            chk = subprocess.run(
                [node, "--check", str(WEB_DIR / "app.js")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(chk.returncode, 0, chk.stderr)

        outputs = _run_render_rich_text_in_node(
            [
                ("Hi @111111111 and @999999999", {"111111111": "Alice"}),
                ("See https://example.com/@111111111/post", {"111111111": "Alice"}),
                ("Email user@111111111 or a/@111111111 or a.@111111111 or a-@111111111", {"111111111": "Alice"}),
                ("<script>alert(1)</script> @111111111", {"111111111": "<Bob> & \"Co\""}),
                ("請問@111111111", {"111111111": "Alice"}),
            ]
        )
        self.assertEqual(
            outputs[0],
            'Hi <span class="mention">@Alice</span> and @999999999',
        )
        self.assertEqual(
            outputs[1],
            'See <a href="https://example.com/@111111111/post" target="_blank" rel="noopener noreferrer">https://example.com/@111111111/post</a>',
        )
        self.assertEqual(
            outputs[2],
            "Email user@111111111 or a/@111111111 or a.@111111111 or a-@111111111",
        )
        self.assertEqual(
            outputs[3],
            '&lt;script&gt;alert(1)&lt;/script&gt; <span class="mention">@&lt;Bob&gt; &amp; &quot;Co&quot;</span>',
        )
        self.assertEqual(
            outputs[4],
            '請問<span class="mention">@Alice</span>',
        )

    def test_ghost_bubbles_hidden_and_mentions_served_across_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_dir = Path(tmp) / "vault"
            init_vault_db(vault_dir)
            chat_jid = "120363000000000003@g.us"
            conn = connect_vault(vault_dir)
            try:
                conn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, 'Test Chat', 'group', 1700000200)",
                    (chat_jid,),
                )
                conn.execute(
                    "INSERT INTO contacts (jid, display_name) VALUES ('15550101234@s.whatsapp.net', 'Alice')"
                )
                conn.execute(
                    "INSERT INTO lid_mappings (lid_jid, canonical_jid) VALUES ('111222333@lid', '15550101234@s.whatsapp.net')"
                )
                rows = [
                    # Visible messages
                    (chat_jid, "V-TEXT", 100.0, 0, "15550101234@s.whatsapp.net", "Alice", 0, "Hello @111222333", None, None, None, 1, None),
                    (chat_jid, "V-UNDL", 110.0, 0, "15550101234@s.whatsapp.net", "Alice", 1, None, None, None, None, 0, None),
                    (chat_jid, "V-TPL", 120.0, 0, "15550101234@s.whatsapp.net", "Alice", 23, None, None, None, None, 0, json.dumps({"template": {"buttons": [{"kind": "reply", "label": "OK"}]}})),
                    (chat_jid, "V-41-TXT", 130.0, 0, "15550101234@s.whatsapp.net", "Alice", 41, "View once text", None, None, None, 0, None),
                    (chat_jid, "V-20-MED", 140.0, 0, "15550101234@s.whatsapp.net", "Alice", 20, None, None, "Media/a.webp", None, 0, None),
                    (chat_jid, "V-POLL", 150.0, 0, "15550101234@s.whatsapp.net", "Alice", 46, "Lunch?", None, None, None, 0, json.dumps({"poll": {"question": "Lunch?", "options": [], "total_votes": 0}})),
                    # Visible latest message with @mention & URL for sidebar preview fallback
                    (chat_jid, "V-LAST", 160.0, 1, None, None, 0, "Ping @111222333 and @999888777 https://example.com/@111222333", None, None, "Quoted @111222333", 0, None),
                    # Ghost rows after V-LAST (must be hidden in timeline, starred, search, and sidebar)
                    (chat_jid, "G-66", 170.0, 0, None, None, 66, None, None, None, None, 1, None),
                    (chat_jid, "G-66-RX", 180.0, 0, None, None, 66, None, None, None, None, 0, json.dumps({"reactions": [{"emoji": "👍", "sender_jid": "15550101234@s.whatsapp.net"}]})),
                    (chat_jid, "G-75", 190.0, 0, None, None, 75, None, None, None, None, 0, None),
                    (chat_jid, "G-76", 200.0, 0, None, None, 76, None, None, None, None, 0, None),
                    (chat_jid, "G-28", 210.0, 0, None, None, 28, None, None, None, None, 0, None),
                    (chat_jid, "G-39-RX", 220.0, 0, None, None, 39, None, None, None, None, 0, json.dumps({"reactions": [{"emoji": "❤️", "sender_jid": "15550101234@s.whatsapp.net"}]})),
                    (chat_jid, "G-41-EMPTY", 230.0, 0, None, None, 41, None, None, None, None, 0, None),
                    (chat_jid, "G-20-EMPTY", 240.0, 0, None, None, 20, None, None, None, None, 0, None),
                ]
                conn.executemany(
                    """
                    INSERT INTO messages (
                        chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name,
                        msg_type, text, caption, media_rel_path, quoted_preview, is_starred, extra_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                conn.commit()
            finally:
                conn.close()

            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                cj_enc = urllib.parse.quote(chat_jid, safe="")

                with urllib.request.urlopen(f"{base}/api/chats") as r:
                    chats_data = json.loads(r.read())
                self.assertEqual(len(chats_data["chats"]), 1)
                self.assertEqual(
                    chats_data["chats"][0]["last_message_preview"],
                    "You: Ping @Alice and @999888777 https://example.com/@111222333",
                )

                with urllib.request.urlopen(f"{base}/api/chats/{cj_enc}/messages?limit=50") as r:
                    msgs_data = json.loads(r.read())
                stanzas = [m["stanza_id"] for m in msgs_data["messages"]]
                self.assertEqual(
                    stanzas,
                    ["V-TEXT", "V-UNDL", "V-TPL", "V-41-TXT", "V-20-MED", "V-POLL", "V-LAST"],
                )
                by_stanza = {m["stanza_id"]: m for m in msgs_data["messages"]}
                self.assertEqual(by_stanza["V-TEXT"]["mentions"], {"111222333": "Alice"})
                self.assertEqual(by_stanza["V-LAST"]["mentions"], {"111222333": "Alice"})
                self.assertNotIn("mentions", by_stanza["V-POLL"])

                with urllib.request.urlopen(f"{base}/api/chats/{cj_enc}/starred") as r:
                    starred_data = json.loads(r.read())
                self.assertEqual(starred_data["total"], 1)
                self.assertEqual([i["stanza_id"] for i in starred_data["items"]], ["V-TEXT"])
                self.assertEqual(starred_data["items"][0]["mentions"], {"111222333": "Alice"})

                with urllib.request.urlopen(f"{base}/api/search?q=111222333") as r:
                    search_data = json.loads(r.read())
                self.assertEqual(len(search_data["results"]), 2)
                self.assertEqual(search_data["results"][0]["mentions"], {"111222333": "Alice"})
            finally:
                server.shutdown()
                server.server_close()

    def test_canonicalize_extra_obj_recomputes_poll_counts_on_dedup(self) -> None:
        lid_to_pn = {
            "101@lid": "15550100101@s.whatsapp.net",
            "102@lid": "15550100102@s.whatsapp.net",
        }
        extra = {
            "poll": {
                "question": "Dinner?",
                "selectable_count": 0,
                "total_votes": 5,
                "options": [
                    {
                        "text": "Tacos",
                        "votes": 3,
                        "voted_by_me": True,
                        "voters": ["101@lid", "15550100101@s.whatsapp.net"],
                    },
                    {
                        "text": "Ramen",
                        "votes": 2,
                        "voted_by_me": False,
                        "voters": ["102@lid", "15550100102@s.whatsapp.net"],
                    },
                ],
            }
        }
        changed = _canonicalize_extra_obj(extra, lid_to_pn)
        self.assertTrue(changed)
        poll = extra["poll"]
        self.assertEqual(poll["options"][0]["voters"], ["15550100101@s.whatsapp.net"])
        self.assertEqual(poll["options"][0]["votes"], 2)  # 1 voter + voted_by_me
        self.assertEqual(poll["options"][1]["voters"], ["15550100102@s.whatsapp.net"])
        self.assertEqual(poll["options"][1]["votes"], 1)  # 1 voter + not voted_by_me
        self.assertEqual(poll["total_votes"], 3)


if __name__ == "__main__":
    unittest.main()
