"""Unit tests for structural LID-to-name/phone SSOT (wa_vault.identity)."""

from __future__ import annotations

import base64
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

from wa_vault.identity import (
    IdentityResolver,
    clean_person_field,
    format_phone_from_jid,
    format_phone_number,
    is_lid_jid,
    is_protobuf_b64_blob,
    replace_tokens_plain,
)
from wa_vault.ingest import (
    CORE_DATA_EPOCH,
    apply_contact_enrichment,
    ingest_from_decrypted_files,
    refresh_vault_metadata_from_chatstorage,
)
from wa_vault.locations import merge_vaults
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import WEB_DIR, create_server


def _run_js(cases: dict) -> dict:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node executable not available")
    app_js = str(WEB_DIR / "app.js")
    script = (
        "const { renderRichText, deriveWhatsAppLinks } = require(process.argv[1]);\n"
        "const input = JSON.parse(process.argv[2]);\n"
        "const out = {\n"
        "  rich: (input.rich || []).map(([t, m]) => renderRichText(t, m)),\n"
        "  links: (input.links || []).map((c) => deriveWhatsAppLinks(c)),\n"
        "};\n"
        "process.stdout.write(JSON.stringify(out));\n"
    )
    res = subprocess.run(
        [node, "-e", script, app_js, json.dumps(cases)],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(res.stdout)


class IdentitySSOTTests(unittest.TestCase):
    def test_clean_person_field_and_phone_helpers(self) -> None:
        # Protobuf wire blob (field 1 varint = 1, field 2 bytes = "hi")
        proto_blob = base64.b64encode(b"\x08\x01\x12\x02hi").decode("ascii")
        plus_tag = "+" + base64.b64encode(b"\x0a\x03Dad").decode("ascii")

        self.assertTrue(is_protobuf_b64_blob(proto_blob))
        self.assertIsNone(clean_person_field(None))
        self.assertIsNone(clean_person_field("   "))
        self.assertIsNone(clean_person_field("10000000001@lid"))
        self.assertIsNone(clean_person_field("15550100001@s.whatsapp.net"))
        self.assertIsNone(clean_person_field("120363000000000001@g.us"))
        self.assertIsNone(clean_person_field("status@broadcast"))
        self.assertIsNone(clean_person_field("120363@newsletter"))
        self.assertIsNone(clean_person_field(proto_blob))
        self.assertIsNone(clean_person_field(plus_tag))
        self.assertIsNone(clean_person_field("10000000001"))  # bare 11-digit ID
        self.assertEqual(clean_person_field("  \u200eAlice  "), "Alice")
        self.assertEqual(clean_person_field("Unit 42"), "Unit 42")
        self.assertEqual(clean_person_field("+Anna"), "+Anna")

        self.assertTrue(is_lid_jid("10000000001@lid"))
        self.assertFalse(is_lid_jid("15550100001@s.whatsapp.net"))

        self.assertEqual(format_phone_from_jid("85261234567:2@s.whatsapp.net"), "+852 6123 4567")
        self.assertEqual(format_phone_from_jid("8613800138000@s.whatsapp.net"), "+86 138 0013 8000")
        self.assertEqual(format_phone_from_jid("15550100001@s.whatsapp.net"), "+15550100001")
        self.assertIsNone(format_phone_from_jid("10000000001@lid"))
        self.assertIsNone(format_phone_from_jid("120363000000000001@g.us"))

        self.assertEqual(format_phone_number("15550100001"), "+15550100001")
        self.assertEqual(format_phone_number("+1 555-010-0001"), "+1 555-010-0001")
        self.assertEqual(format_phone_number("85261234567@s.whatsapp.net"), "+852 6123 4567")
        self.assertIsNone(format_phone_number("10000000001@lid"))
        self.assertIsNone(format_phone_number(proto_blob))
        self.assertIsNone(format_phone_number("not-a-phone"))

    def test_identity_resolver_precedence_and_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_dir = Path(tmp) / "vault"
            init_vault_db(vault_dir)
            chat_jid = "120363000000000099@g.us"
            conn = connect_vault(vault_dir)
            try:
                conn.executemany(
                    "INSERT INTO lid_mappings (lid_jid, canonical_jid) VALUES (?, ?)",
                    [
                        ("10000000001@lid", "15550100001@s.whatsapp.net"),
                        ("10000000002@lid", "15550100002@s.whatsapp.net"),
                        ("10000000003@lid", "15550100003@s.whatsapp.net"),
                        ("10000000004@lid", "15550100004@s.whatsapp.net"),
                        ("10000000005@lid", "15550100005@s.whatsapp.net"),
                        ("10000000006@lid", "15550100006@s.whatsapp.net"),
                        ("10000000007@lid", "15550100007@s.whatsapp.net"),
                        ("10000000008@lid", "15550100008@s.whatsapp.net"),
                    ],
                )
                conn.executemany(
                    "INSERT INTO contacts (jid, display_name, push_name, phone_number) VALUES (?, ?, ?, ?)",
                    [
                        ("15550100001@s.whatsapp.net", "Canon Display", "CanonPush", "+15550100001"),
                        ("10000000001@lid", "Orig Display", "OrigPush", None),
                        ("15550100002@s.whatsapp.net", None, "CanonPushOnly", None),
                        ("10000000002@lid", "Orig Wins Over Push", None, None),
                        ("15550100003@s.whatsapp.net", None, "CanonPush3", None),
                        ("10000000003@lid", None, "OrigPush3", None),
                        ("10000000004@lid", None, "OrigPush4", None),
                        ("15550100007@s.whatsapp.net", None, None, "15550100077"),
                    ],
                )
                conn.execute(
                    "INSERT INTO group_members (chat_jid, member_jid, display_name) VALUES (?, '15550100005@s.whatsapp.net', 'Group Rost 5')",
                    (chat_jid,),
                )
                conn.commit()

                jids = [f"1000000000{i}@lid" for i in range(1, 10)]
                resolver = IdentityResolver(conn, jids=jids, chat_jids=[chat_jid])

                self.assertEqual(resolver.resolve("10000000001@lid")["display_name"], "Canon Display")
                self.assertEqual(resolver.resolve("10000000002@lid")["display_name"], "Orig Wins Over Push")
                self.assertEqual(resolver.resolve("10000000003@lid")["display_name"], "~CanonPush3")
                self.assertEqual(resolver.resolve("10000000004@lid")["display_name"], "~OrigPush4")
                self.assertEqual(resolver.resolve("10000000005@lid", chat_jid=chat_jid)["display_name"], "Group Rost 5")
                self.assertEqual(resolver.resolve("10000000006@lid", fallback_name="Msg Fallback")["display_name"], "Msg Fallback")
                self.assertEqual(resolver.resolve("10000000007@lid")["display_name"], "+15550100077")
                self.assertEqual(resolver.resolve("10000000008@lid")["display_name"], "+15550100008")
                unmapped = resolver.resolve("10000000009@lid")
                self.assertEqual(unmapped["display_name"], "WhatsApp Member")
                self.assertTrue(unmapped["is_unresolved_lid"])

                # Token resolution across @mentions (incl. mapped w/o contacts row) & literal @lid shapes
                sample_texts = [
                    "Ping @10000000008 and @99999999999 https://example.com/@10000000001 user@10000000001",
                    "10000000001@lid;10000000008@lid,10000000009@lid 10000000001:12@lid",
                    '{"author":"10000000003@lid"} \x1310000000008@lid\x10\x01',
                ]
                tok_map = resolver.resolve_tokens_in_texts(chat_jid, sample_texts)
                self.assertEqual(tok_map["10000000008"], "+15550100008")
                self.assertNotIn("99999999999", tok_map)
                self.assertEqual(tok_map["10000000001@lid"], "Canon Display")
                self.assertEqual(tok_map["10000000008@lid"], "+15550100008")
                self.assertEqual(tok_map["10000000009@lid"], "WhatsApp Member")
                self.assertEqual(tok_map["10000000001:12@lid"], "Canon Display")
                self.assertEqual(tok_map["10000000003@lid"], "~CanonPush3")

                self.assertEqual(
                    replace_tokens_plain(sample_texts[0], tok_map),
                    "Ping @+15550100008 and @99999999999 https://example.com/@10000000001 user@10000000001",
                )
                self.assertEqual(
                    replace_tokens_plain(sample_texts[1], tok_map),
                    "Canon Display;+15550100008,WhatsApp Member Canon Display",
                )
                self.assertEqual(
                    replace_tokens_plain(sample_texts[2], tok_map),
                    '{"author":"~CanonPush3"} \x13+15550100008\x10\x01',
                )
            finally:
                conn.close()

    def test_all_server_endpoints_resolve_lids_with_zero_leaks(self) -> None:
        proto_blob = base64.b64encode(b"\x08\x01\x12\x02hi").decode("ascii")
        with tempfile.TemporaryDirectory() as tmp:
            vault_dir = Path(tmp) / "vault"
            init_vault_db(vault_dir)
            dm_lid = "10000000010@lid"
            dm_pn = "15550100010@s.whatsapp.net"
            alice_lid = "10000000011@lid"
            alice_pn = "15550100011@s.whatsapp.net"
            bob_lid = "10000000012@lid"
            bob_pn = "15550100012@s.whatsapp.net"
            unmapped_lid = "10000000019@lid"
            grp = "120363000000000010@g.us"

            conn = connect_vault(vault_dir)
            try:
                conn.execute(
                    "INSERT INTO sources (source_id, label, source_type, uri, ingested_at) VALUES ('s1', 'B1', 'local_ios_backup', 'file:///b1', '2026-01-01')"
                )
                conn.executemany(
                    "INSERT INTO lid_mappings (lid_jid, canonical_jid) VALUES (?, ?)",
                    [
                        (dm_lid, dm_pn),
                        (alice_lid, alice_pn),
                        (bob_lid, bob_pn),
                    ],
                )
                conn.executemany(
                    "INSERT INTO contacts (jid, display_name, push_name, phone_number) VALUES (?, ?, ?, ?)",
                    [
                        (dm_pn, "Dana DM", "DanaPush", "+15550100010"),
                        (alice_pn, "Alice", "AlicePush", "+15550100011"),
                        (bob_pn, None, proto_blob, None),
                    ],
                )
                conn.executemany(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts, creator_jid, owner_jid) VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (dm_lid, dm_lid, "dm", 1700000300, None, None),
                        (grp, "Team Group", "group", 1700000400, alice_lid, unmapped_lid),
                    ],
                )
                conn.executemany(
                    "INSERT INTO group_members (chat_jid, member_jid, display_name, is_admin, is_active) VALUES (?, ?, ?, ?, ?)",
                    [
                        (grp, alice_lid, None, 1, 1),
                        (grp, bob_lid, "Bob Roster", 0, 1),
                        (grp, unmapped_lid, unmapped_lid, 0, 1),
                    ],
                )
                # Overlap media so cleanup-checklist includes the @lid DM chat
                conn.execute(
                    "INSERT INTO backup_file_index (source_id, domain, relative_path, file_id, size, file_blob) "
                    "VALUES ('s1', 'AppDomainGroup-group.net.whatsapp.WhatsApp.shared', 'Media/dm.jpg', 'fid1', 1024, X'00')"
                )
                extra_poll_rx = json.dumps(
                    {
                        "reactions": [{"emoji": "👍", "sender_jid": alice_lid}],
                        "poll": {
                            "question": "Go?",
                            "total_votes": 2,
                            "options": [
                                {"text": "Yes", "votes": 2, "voted_by_me": False, "voters": [alice_lid, alice_pn, bob_lid]},
                            ],
                        },
                    }
                )
                msg_rows = [
                    (dm_lid, "DM-1", 100.0, 0, dm_lid, dm_lid, 1, None, "See @10000000012", None, None, "abc" * 21 + "a", "Media/dm.jpg", 1, None),
                    (grp, "G-1", 110.0, 0, alice_lid, alice_lid, 6, f"{alice_lid};{bob_lid},{unmapped_lid}", None, None, None, None, None, 0, None),
                    (grp, "G-2", 120.0, 0, bob_lid, proto_blob, 10, "10000000011:12@lid", None, None, None, None, None, 0, None),
                    (grp, "G-3", 130.0, 0, alice_lid, alice_lid, 6, json.dumps({"author": alice_lid}), None, None, None, None, None, 0, None),
                    (grp, "G-4", 140.0, 0, alice_lid, alice_lid, 0, "Check https://example.com @10000000012", "Link cap", alice_lid, f"Quoted mention {bob_lid}", None, None, 1, extra_poll_rx),
                    (grp, "G-5", 150.0, 0, alice_lid, alice_lid, 1, None, "Photo for 10000000012@lid", None, None, "def" * 21 + "d", "Media/g.jpg", 0, None),
                    (grp, "G-6", 160.0, 0, bob_lid, bob_lid, 0, f"Last note {alice_lid} and @10000000012", None, None, None, None, None, 0, None),
                ]
                conn.executemany(
                    """
                    INSERT INTO messages (
                        chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name,
                        msg_type, text, caption, quoted_sender_jid, quoted_preview,
                        media_sha256, media_rel_path, is_starred, extra_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    msg_rows,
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
                dm_enc = urllib.parse.quote(dm_lid, safe="")
                grp_enc = urllib.parse.quote(grp, safe="")

                # /api/chats
                chats = json.loads(urllib.request.urlopen(f"{base}/api/chats").read())["chats"]
                by_chat = {c["chat_jid"]: c for c in chats}
                self.assertEqual(by_chat[dm_lid]["display_name"], "Dana DM")
                self.assertEqual(by_chat[dm_lid]["canonical_jid"], dm_pn)
                self.assertEqual(by_chat[dm_lid]["phone_number"], "+15550100010")
                self.assertEqual(by_chat[grp]["creator_name"], "Alice")
                self.assertEqual(by_chat[grp]["creator_jid"], alice_pn)
                self.assertEqual(by_chat[grp]["owner_name"], "WhatsApp Member")
                self.assertEqual(
                    by_chat[grp]["last_message_preview"],
                    "Bob Roster: Last note Alice and @Bob Roster",
                )
                self.assertNotIn("@lid", by_chat[grp]["last_message_preview"])

                # /api/chats/<jid>/messages
                msgs_payload = json.loads(urllib.request.urlopen(f"{base}/api/chats/{grp_enc}/messages").read())
                self.assertEqual(msgs_payload["chat"]["creator_name"], "Alice")
                by_s = {m["stanza_id"]: m for m in msgs_payload["messages"]}
                self.assertEqual(by_s["G-1"]["mentions"][alice_lid], "Alice")
                self.assertEqual(by_s["G-1"]["mentions"][bob_lid], "Bob Roster")
                self.assertEqual(by_s["G-1"]["mentions"][unmapped_lid], "WhatsApp Member")
                self.assertEqual(by_s["G-2"]["mentions"]["10000000011:12@lid"], "Alice")
                self.assertEqual(by_s["G-2"]["sender_name"], "Bob Roster")
                self.assertEqual(by_s["G-2"]["sender_jid"], bob_pn)
                self.assertEqual(by_s["G-3"]["mentions"][alice_lid], "Alice")
                self.assertEqual(by_s["G-4"]["quote"]["sender_name"], "Alice")
                self.assertEqual(by_s["G-4"]["quoted_sender_jid"], alice_pn)
                self.assertEqual(by_s["G-4"]["mentions"][bob_lid], "Bob Roster")
                self.assertEqual(by_s["G-4"]["extra"]["reactions"][0]["sender_jid"], alice_pn)
                self.assertEqual(by_s["G-4"]["extra"]["reactions"][0]["sender_name"], "Alice")
                poll_opt = by_s["G-4"]["extra"]["poll"]["options"][0]
                self.assertEqual(poll_opt["voters"], [alice_pn, bob_pn])
                self.assertEqual(poll_opt["voter_names"], ["Alice", "Bob Roster"])

                # /api/chats/<jid>/info (group + DM)
                g_info = json.loads(urllib.request.urlopen(f"{base}/api/chats/{grp_enc}/info").read())
                self.assertEqual(g_info["chat"]["creator_name"], "Alice")
                self.assertEqual(g_info["chat"]["owner_name"], "WhatsApp Member")
                m_by_jid = {m["member_jid"]: m for m in g_info["members"]}
                self.assertEqual(m_by_jid[alice_lid]["display_name"], "Alice")
                self.assertEqual(m_by_jid[alice_lid]["canonical_jid"], alice_pn)
                self.assertEqual(m_by_jid[alice_lid]["phone_number"], "+15550100011")
                self.assertFalse(m_by_jid[alice_lid]["is_lid"])
                self.assertEqual(m_by_jid[bob_lid]["display_name"], "Bob Roster")
                self.assertIsNone(m_by_jid[bob_lid]["push_name"])  # protobuf blob cleaned
                self.assertEqual(m_by_jid[unmapped_lid]["display_name"], "WhatsApp Member")
                self.assertTrue(m_by_jid[unmapped_lid]["is_lid"])

                d_info = json.loads(urllib.request.urlopen(f"{base}/api/chats/{dm_enc}/info").read())
                self.assertEqual(d_info["chat"]["display_name"], "Dana DM")
                self.assertEqual(d_info["contact"]["canonical_jid"], dm_pn)
                self.assertEqual(d_info["contact"]["phone_number"], "+15550100010")
                self.assertEqual(d_info["contact"]["push_name"], "DanaPush")

                # /api/chats/<jid>/media (media + links)
                media_items = json.loads(urllib.request.urlopen(f"{base}/api/chats/{grp_enc}/media?tab=media").read())["items"]
                self.assertEqual(media_items[0]["sender_name"], "Alice")
                self.assertEqual(media_items[0]["mentions"][bob_lid], "Bob Roster")

                link_items = json.loads(urllib.request.urlopen(f"{base}/api/chats/{grp_enc}/media?tab=links").read())["items"]
                self.assertEqual(link_items[0]["sender_name"], "Alice")
                self.assertEqual(link_items[0]["mentions"]["10000000012"], "Bob Roster")

                # /api/chats/<jid>/starred
                starred_items = json.loads(urllib.request.urlopen(f"{base}/api/chats/{grp_enc}/starred").read())["items"]
                self.assertEqual(starred_items[0]["sender_name"], "Alice")
                self.assertEqual(starred_items[0]["mentions"]["10000000012"], "Bob Roster")

                # /api/search
                search_res = json.loads(urllib.request.urlopen(f"{base}/api/search?q=10000000012").read())["results"]
                self.assertTrue(search_res)
                by_st = {r["stanza_id"]: r for r in search_res}
                self.assertEqual(by_st["DM-1"]["chat_name"], "Dana DM")
                self.assertEqual(by_st["DM-1"]["sender_name"], "Dana DM")
                self.assertEqual(by_st["DM-1"]["mentions"]["10000000012"], "+15550100012")
                self.assertEqual(by_st["G-4"]["mentions"]["10000000012"], "Bob Roster")

                # /api/export/cleanup-checklist
                checklist = urllib.request.urlopen(f"{base}/api/export/cleanup-checklist").read().decode("utf-8")
                self.assertIn("**Dana DM**", checklist)
                self.assertNotIn("@lid", checklist)
            finally:
                server.shutdown()
                server.server_close()

    def test_app_js_render_rich_text_links_and_no_is_raw_lid(self) -> None:
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("isRawLid", js)

        res = _run_js(
            {
                "rich": [
                    ("10000000001@lid;10000000002:4@lid", {"10000000001@lid": "Alice", "10000000002:4@lid": "Bob"}),
                    ('{"author":"10000000001@lid"}', {"10000000001@lid": "<XSS>&\"x\""}),
                    ("Ping @10000000001 & https://example.com/@10000000001 a@10000000001", {"10000000001": "Alice"}),
                    ("\x1310000000001@lid\x10\x01", {"10000000001@lid": "+15550100001"}),
                ],
                "links": [
                    {"chat_jid": "10000000010@lid", "canonical_jid": "15550100010@s.whatsapp.net", "phone_number": None, "display_name": "Dana DM"},
                    {"chat_jid": "10000000019@lid", "canonical_jid": "10000000019@lid", "phone_number": None, "display_name": "Unmapped"},
                    {"chat_jid": "120363000000000010@g.us", "canonical_jid": "120363000000000010@g.us", "phone_number": "+15550100010", "display_name": "Group"},
                ],
            }
        )
        self.assertEqual(
            res["rich"][0],
            '<span class="mention">Alice</span>;<span class="mention">Bob</span>',
        )
        self.assertEqual(
            res["rich"][1],
            '{&quot;author&quot;:&quot;<span class="mention">&lt;XSS&gt;&amp;&quot;x&quot;</span>&quot;}',
        )
        self.assertEqual(
            res["rich"][2],
            'Ping <span class="mention">@Alice</span> &amp; <a href="https://example.com/@10000000001" target="_blank" rel="noopener noreferrer">https://example.com/@10000000001</a> a@10000000001',
        )
        self.assertEqual(
            res["rich"][3],
            '\x13<span class="mention">+15550100001</span>\x10\x01',
        )
        self.assertEqual(res["links"][0]["mode"], "direct")
        self.assertEqual(res["links"][0]["digits"], "15550100010")
        self.assertEqual(res["links"][1]["mode"], "copy_open")
        self.assertEqual(res["links"][2]["mode"], "copy_open")

    def test_locations_merge_vaults_and_ingest_write_time_ssot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            dst = root / "dst"
            init_vault_db(src)
            init_vault_db(dst)
            sconn = connect_vault(src)
            try:
                sconn.execute(
                    "INSERT INTO lid_mappings (lid_jid, canonical_jid) VALUES ('10000000021@lid', '15550100021@s.whatsapp.net')"
                )
                sconn.commit()
            finally:
                sconn.close()
            merge_vaults(src, dst)
            tconn = connect_vault(dst, readonly=True)
            try:
                row = tconn.execute(
                    "SELECT canonical_jid FROM lid_mappings WHERE lid_jid = '10000000021@lid'"
                ).fetchone()
                self.assertEqual(row[0], "15550100021@s.whatsapp.net")
            finally:
                tconn.close()

            # apply_contact_enrichment persists lid_mappings
            lid_db = root / "LID.sqlite"
            lconn = sqlite3.connect(str(lid_db))
            lconn.execute("CREATE TABLE ZWAZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER TEXT, ZPHONENUMBER TEXT)")
            lconn.execute(
                "INSERT INTO ZWAZACCOUNT VALUES (1, '10000000022@lid', '15550100022@s.whatsapp.net')"
            )
            lconn.commit()
            lconn.close()
            dconn = connect_vault(dst)
            try:
                apply_contact_enrichment(dconn, lid_db_path=lid_db)
                dconn.commit()
                self.assertEqual(
                    dconn.execute("SELECT canonical_jid FROM lid_mappings WHERE lid_jid = '10000000022@lid'").fetchone()[0],
                    "15550100022@s.whatsapp.net",
                )
            finally:
                dconn.close()

            # refresh merges existing lid_mappings AND sibling ContactsV2.sqlite
            c2_db = root / "ContactsV2.sqlite"
            c2 = sqlite3.connect(str(c2_db))
            c2.execute("CREATE TABLE ZWAADDRESSBOOKCONTACT (ZLID TEXT, ZWHATSAPPID TEXT)")
            c2.execute(
                "INSERT INTO ZWAADDRESSBOOKCONTACT VALUES ('10000000023@lid', '15550100023@s.whatsapp.net')"
            )
            c2.commit()
            c2.close()

            chat_db = root / "ChatStorage.sqlite"
            manifest_plist = root / "Manifest.plist"
            manifest_plist.write_bytes(plistlib.dumps({"IsEncrypted": False}))
            manifest_db = root / "Manifest.db"
            mconn = sqlite3.connect(str(manifest_db))
            mconn.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)")
            mconn.commit()
            mconn.close()

            cc = sqlite3.connect(str(chat_db))
            cc.executescript(
                """
                CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT, ZLASTMESSAGETEXT TEXT, ZLASTMESSAGEDATE REAL, ZSESSIONTYPE INTEGER);
                CREATE TABLE ZWAMESSAGE (Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZSTANZAID TEXT, ZMESSAGEDATE REAL, ZISFROMME INTEGER, ZFROMJID TEXT, ZTOJID TEXT, ZMESSAGETYPE INTEGER, ZGROUPEVENTTYPE INTEGER, ZTEXT TEXT, ZMEDIAITEM INTEGER, ZMESSAGEINFO INTEGER, ZSTARRED INTEGER, ZPUSHNAME TEXT);
                CREATE TABLE ZWAMEDIAITEM (Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT, ZMEDIAURL TEXT, ZVCARDNAME TEXT, ZVCARDSTRING TEXT, ZFILESIZE INTEGER, ZMOVIEDURATION INTEGER, ZLATITUDE REAL, ZLONGITUDE REAL, ZTITLE TEXT, ZMETADATA BLOB);
                CREATE TABLE ZWAMESSAGEINFO (Z_PK INTEGER PRIMARY KEY, ZRECEIPTINFO BLOB);
                """
            )
            cc.execute(
                "INSERT INTO ZWACHATSESSION VALUES (1, '120363000000000020@g.us', 'Refresh Group', 'hi', ?, 1)",
                (1700000000.0 - CORE_DATA_EPOCH,),
            )
            cc.execute(
                "INSERT INTO ZWAMESSAGE VALUES (1, 1, 'S-UNMAP', ?, 0, '10000000099@lid', NULL, 0, 0, 'hi', NULL, NULL, 0, NULL)",
                (1700000000.0 - CORE_DATA_EPOCH,),
            )
            cc.commit()
            cc.close()

            refresh_vault_metadata_from_chatstorage(dst, chat_db)
            rconn = connect_vault(dst, readonly=True)
            try:
                mapped = {
                    r[0]: r[1]
                    for r in rconn.execute("SELECT lid_jid, canonical_jid FROM lid_mappings").fetchall()
                }
                self.assertEqual(mapped.get("10000000021@lid"), "15550100021@s.whatsapp.net")
                self.assertEqual(mapped.get("10000000023@lid"), "15550100023@s.whatsapp.net")
            finally:
                rconn.close()

            # ingest resolve_name never returns raw @lid for unmapped @lid sender
            ing_vault = root / "ing_vault"
            ingest_from_decrypted_files(
                vault_dir=ing_vault,
                source_id="src-ing",
                label="Ing",
                source_uri="file:///ing",
                chat_db_path=chat_db,
                manifest_db_path=manifest_db,
                manifest_plist_path=manifest_plist,
            )
            iconn = connect_vault(ing_vault, readonly=True)
            try:
                sn = iconn.execute("SELECT sender_name FROM messages WHERE stanza_id = 'S-UNMAP'").fetchone()[0]
                self.assertEqual(sn, "WhatsApp Member")
                self.assertNotIn("@lid", sn or "")
            finally:
                iconn.close()


if __name__ == "__main__":
    unittest.main()
