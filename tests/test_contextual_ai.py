# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Tests for Part B Contextual AI backend, user_annotations, AI settings, and calendar export."""

from __future__ import annotations

import json
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from wa_vault.calendar_export import build_ics_event, build_reminder_payload
from wa_vault.contextual_ai import (
    CONTEXTUAL_ACTIONS,
    build_contextual_prompts,
    call_openai_compatible,
    extract_json_object,
    resolve_target_context,
    run_contextual_action,
)
from wa_vault.enrich import (
    ANNOTATION_TARGET_TYPES,
    DEFAULT_LLM_ENGINE,
    connect_enrich,
    create_user_annotation,
    delete_user_annotation,
    enrich_db_path,
    init_enrich_db,
    list_user_annotations,
    replace_topics_for_engine,
    update_user_annotation,
    upsert_chat_profile,
    upsert_enrichment,
    upsert_thread_enrichment,
    upsert_topic_briefing,
)
from wa_vault.layered import LayeredVaultReader
from wa_vault.locations import location_id_for_path
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import WEB_DIR, create_server
from wa_vault.settings import AppSettings, is_loopback_url


def _build_synthetic_fixture(root: Path) -> dict[str, Any]:
    vault_dir = root / "vault"
    init_vault_db(vault_dir)
    img_sha = "a" * 64
    img_rel = f"aa/{img_sha}.jpg"
    (vault_dir / "media" / "aa").mkdir(parents=True, exist_ok=True)
    (vault_dir / "media" / img_rel).write_bytes(b"\xff\xd8\xff\xe0fake-jpeg")

    chat_dm = "11111@s.whatsapp.net"
    chat_grp = "22222@g.us"

    vconn = connect_vault(vault_dir)
    try:
        vconn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
            (chat_dm, "Alice Test", "dm", 1740000400.0),
        )
        vconn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
            (chat_grp, "Project Alpha Group", "group", 1740000500.0),
        )
        vconn.execute(
            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
            (img_sha, ".jpg", "image/jpeg", 256, img_rel),
        )
        msgs = [
            (chat_dm, "STZ-1", 1740000100.0, 0, "Alice Test", 0, "Morning, can we meet Friday at 3pm?", None, None, None, None),
            (chat_dm, "STZ-2", 1740000200.0, 1, None, 0, "Sure, let's meet at Central Cafe.", None, None, None, None),
            (chat_dm, "STZ-3", 1740000300.0, 0, "Alice Test", 1, None, "Receipt attached", img_sha, "image/jpeg", img_rel),
            (chat_dm, "STZ-4", 1740000400.0, 1, None, 0, "Got it, I will log the receipt.", None, None, None, None),
            (chat_grp, "STZ-G1", 1740000500.0, 0, "Bob Test", 0, "Project Alpha milestone review next Tuesday.", None, None, None, None),
        ]
        for cj, stz, ts, me, sn, mt, txt, cap, sha, mime, rpath in msgs:
            vconn.execute(
                """
                INSERT INTO messages
                    (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type,
                     text, caption, media_sha256, media_mime, media_rel_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cj, stz, ts, me, sn, mt, txt, cap, sha, mime, rpath),
            )
        vconn.commit()
    finally:
        vconn.close()

    init_enrich_db(vault_dir)
    econn = connect_enrich(vault_dir)
    try:
        upsert_enrichment(
            econn,
            {
                "sha256": img_sha,
                "task": "ocr",
                "engine": "apple-vision-26",
                "lang": "en",
                "text": "Merchant Cafe\n2025-02-19\nTotal HKD 128.50",
                "data_json": {"line_count": 3},
                "elapsed_ms": 20,
            },
        )
        upsert_thread_enrichment(
            econn,
            {
                "chat_jid": chat_dm,
                "window_key": "2025-02",
                "task": "receipt",
                "engine": DEFAULT_LLM_ENGINE,
                "lang": "en",
                "text": "Merchant Cafe HKD 128.50",
                "data_json": {
                    "receipts": [
                        {
                            "merchant": "Merchant Cafe",
                            "date": "2025-02-19",
                            "currency": "HKD",
                            "total": 128.5,
                            "payer": "Alice Test",
                            "category": "food",
                            "summary": "Coffee meeting",
                            "stanza_id": "STZ-3",
                        }
                    ]
                },
                "elapsed_ms": 50,
            },
        )
        upsert_thread_enrichment(
            econn,
            {
                "chat_jid": chat_dm,
                "window_key": "2025-02",
                "task": "actions",
                "engine": DEFAULT_LLM_ENGINE,
                "lang": "en",
                "text": "Meet Alice Friday",
                "data_json": {
                    "items": [
                        {
                            "kind": "event",
                            "title": "Coffee with Alice",
                            "due_or_start": "2025-02-21T15:00",
                            "owner": "Me",
                            "location": "Central Cafe",
                            "notes": "Discuss weekly schedule",
                            "stanza_id": "STZ-1",
                        }
                    ]
                },
                "elapsed_ms": 40,
            },
        )
        upsert_thread_enrichment(
            econn,
            {
                "chat_jid": chat_dm,
                "window_key": "2025-02",
                "task": "minutes",
                "engine": DEFAULT_LLM_ENGINE,
                "lang": "en",
                "text": "Scheduled coffee at Central Cafe and logged receipt.",
                "data_json": {
                    "title": "February Sync",
                    "summary": "Arranged Friday coffee and logged Merchant Cafe receipt.",
                    "key_points": [],
                    "decisions": [],
                    "open_questions": [],
                },
                "elapsed_ms": 35,
            },
        )
        upsert_chat_profile(
            econn,
            {
                "chat_jid": chat_dm,
                "engine": DEFAULT_LLM_ENGINE,
                "category": "personal",
                "relevance": "high",
                "summary": "Direct chat with Alice Test about coffee and expenses.",
                "entities": ["Central Cafe"],
                "data_json": {"rationale": "Frequent 1:1 messages"},
                "elapsed_ms": 30,
            },
        )
        replace_topics_for_engine(
            econn,
            DEFAULT_LLM_ENGINE,
            [
                {
                    "topic_id": "project-alpha",
                    "name": "Project Alpha",
                    "kind": "project",
                    "summary": "Planning and coordination for Project Alpha.",
                    "entities": ["Project Alpha"],
                    "chats": [
                        {"chat_jid": chat_grp, "role": "main", "confidence": 0.9},
                        {"chat_jid": chat_dm, "role": "expenses", "confidence": 0.7},
                    ],
                    "rationale": "Shared milestone discussions",
                }
            ],
        )
        upsert_topic_briefing(
            econn,
            {
                "topic_id": "project-alpha",
                "window_key": "2025-02",
                "engine": DEFAULT_LLM_ENGINE,
                "lang": "en",
                "text": "Project Alpha milestone review set for Tuesday; coffee receipt logged.",
                "data_json": {
                    "title": "Project Alpha Feb Briefing",
                    "summary": "Milestone review next Tuesday.",
                    "key_updates": [],
                    "decisions": [],
                    "open_questions": [],
                },
                "elapsed_ms": 45,
            },
        )
        econn.commit()
    finally:
        econn.close()

    return {
        "vault_dir": vault_dir,
        "img_sha": img_sha,
        "chat_dm": chat_dm,
        "chat_grp": chat_grp,
    }


def _http_json(
    url: str, *, method: str = "GET", body: dict | None = None
) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class TestUserAnnotations(unittest.TestCase):
    def test_readonly_non_creation_and_missing_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "vault"
            init_vault_db(vault)
            self.assertEqual(list_user_annotations(vault), [])
            self.assertFalse(enrich_db_path(vault).exists())

            # Create an empty enrich DB lacking user_annotations table
            conn = connect_enrich(vault)
            conn.execute("CREATE TABLE dummy (id INTEGER PRIMARY KEY)")
            conn.commit()
            conn.close()
            self.assertEqual(list_user_annotations(vault), [])

    def test_crud_perms_fts_trigram_and_survival(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "vault"
            init_vault_db(vault)

            with self.assertRaises(ValueError):
                create_user_annotation(vault, target_type="invalid", target_key="k", note_text="x")
            with self.assertRaises(ValueError):
                create_user_annotation(vault, target_type="message", target_key="  ", note_text="x")
            with self.assertRaises(ValueError):
                create_user_annotation(vault, target_type="message", target_key="STZ-1", note_text="  ")

            a1 = create_user_annotation(
                vault,
                target_type="message",
                target_key="STZ-1",
                chat_jid="11111@s.whatsapp.net",
                kind="correction",
                note_text="Meeting moved to Thursday and 精品咖啡豆 confirmed",
                tags=["schedule", "coffee"],
            )
            self.assertEqual(stat.S_IMODE(enrich_db_path(vault).stat().st_mode), 0o600)
            self.assertEqual(a1["tags"], ["schedule", "coffee"])
            self.assertEqual(a1["kind"], "correction")

            # FTS5 trigram ASCII + >=3-char CJK
            self.assertEqual(len(list_user_annotations(vault, q="Thursday")), 1)
            self.assertEqual(len(list_user_annotations(vault, q="咖啡豆")), 1)
            # Short <3-char fallback query
            self.assertEqual(len(list_user_annotations(vault, q="咖啡")), 1)

            # Update removes old token from FTS and adds new token
            updated = update_user_annotation(
                vault, a1["id"], note_text="Meeting moved to Wednesday", tags=["updated"]
            )
            self.assertIsNotNone(updated)
            assert updated is not None
            self.assertEqual(updated["tags"], ["updated"])
            self.assertEqual(list_user_annotations(vault, q="Thursday"), [])
            self.assertEqual(len(list_user_annotations(vault, q="Wednesday")), 1)

            # Survives init_enrich_db + upsert_enrichment
            init_enrich_db(vault)
            econn = connect_enrich(vault)
            try:
                upsert_enrichment(
                    econn,
                    {
                        "sha256": "c" * 64,
                        "task": "ocr",
                        "engine": "apple-vision-26",
                        "text": "Sample",
                    },
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(len(list_user_annotations(vault, target_type="message", target_key="STZ-1")), 1)

            self.assertTrue(delete_user_annotation(vault, a1["id"]))
            self.assertFalse(delete_user_annotation(vault, a1["id"]))
            self.assertIsNone(update_user_annotation(vault, a1["id"], note_text="nope"))


class TestCalendarExport(unittest.TestCase):
    def test_ics_format_escaping_folding_dates_and_uid(self) -> None:
        raw_all_day = build_ics_event(
            title="Project, Sync; Phase\\1",
            start="2025-05-01",
            location="Room A, 10/F",
            description="Line 1\nLine 2; 項目討論非常長的標題用來測試七十五個字元的折行處理是否完全正確不會切斷多位元組字元",
            uid_seed="seed-1",
        )
        self.assertIn(b"\r\n", raw_all_day)
        text_all_day = raw_all_day.decode("utf-8")
        # Every physical line must be <= 75 UTF-8 octets
        for line_bytes in raw_all_day.split(b"\r\n"):
            self.assertLessEqual(len(line_bytes), 75)
        self.assertIn("DTSTART;VALUE=DATE:20250501", text_all_day)
        self.assertIn("DTEND;VALUE=DATE:20250502", text_all_day)
        self.assertIn("SUMMARY:Project\\, Sync\\; Phase\\\\1", text_all_day)
        self.assertIn("Line 1\\nLine 2\\;", text_all_day.replace("\r\n ", ""))

        # Deterministic UID
        raw_again = build_ics_event(
            title="Project, Sync; Phase\\1",
            start="2025-05-01",
            uid_seed="seed-1",
        )
        uid1 = [ln for ln in text_all_day.split("\r\n") if ln.startswith("UID:")][0]
        uid2 = [ln for ln in raw_again.decode("utf-8").split("\r\n") if ln.startswith("UID:")][0]
        self.assertEqual(uid1, uid2)

        # Naive local datetime (+1h default DTEND)
        naive = build_ics_event(title="Lunch", start="2025-05-01T12:30").decode("utf-8")
        self.assertIn("DTSTART:20250501T123000", naive)
        self.assertIn("DTEND:20250501T133000", naive)

        # TZ-aware datetime converts to UTC Z
        utc_ev = build_ics_event(
            title="Call", start="2025-05-01T10:00+08:00", end="2025-05-01T11:30+08:00"
        ).decode("utf-8")
        self.assertIn("DTSTART:20250501T020000Z", utc_ev)
        self.assertIn("DTEND:20250501T033000Z", utc_ev)

        # Errors
        with self.assertRaises(ValueError):
            build_ics_event(title="", start="2025-05-01")
        with self.assertRaises(ValueError):
            build_ics_event(title="Bad", start=None)
        with self.assertRaises(ValueError):
            build_ics_event(title="Bad", start="2025-02-30")

    def test_reminder_payload_shortcut_url(self) -> None:
        payload = build_reminder_payload(
            title="Pay invoice",
            due="2025-05-02",
            notes="Ref #42",
            shortcut_name="Add WhatsApp Reminder",
        )
        self.assertEqual(payload["title"], "Pay invoice")
        self.assertTrue(payload["shortcut_url"].startswith("shortcuts://run-shortcut?"))
        parsed = urllib.parse.urlparse(payload["shortcut_url"])
        q = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(q["name"], ["Add WhatsApp Reminder"])
        self.assertEqual(q["input"], ["text"])
        self.assertIn("Pay invoice", q["text"][0])
        self.assertIn("Due: 2025-05-02", q["text"][0])


class TestSettingsAI(unittest.TestCase):
    def test_ai_settings_validation_loopback_and_public_dict(self) -> None:
        self.assertTrue(is_loopback_url("http://127.0.0.1:11434/v1"))
        self.assertTrue(is_loopback_url("http://localhost:8080/v1"))
        self.assertTrue(is_loopback_url("http://[::1]:8000"))
        self.assertFalse(is_loopback_url("https://api.example.com/v1"))
        self.assertFalse(is_loopback_url("http://192.168.1.50:8080/v1"))
        self.assertFalse(is_loopback_url(""))

        with tempfile.TemporaryDirectory() as tmp:
            s = AppSettings(Path(tmp) / "settings.json")
            pub0 = s.to_public_dict()
            self.assertNotIn("ai_api_key", pub0)
            self.assertFalse(pub0["ai_api_key_set"])

            s.update(
                ai_provider="openai-compatible",
                ai_base_url="http://127.0.0.1:11434/v1",
                ai_model="qwen3",
                ai_allow_cloud=False,
                ai_api_key="sk-secret-test",
                reminders_shortcut_name="Custom Shortcut",
            )
            pub1 = s.to_public_dict()
            self.assertNotIn("ai_api_key", pub1)
            self.assertTrue(pub1["ai_api_key_set"])
            self.assertEqual(s.to_dict()["ai_api_key"], "sk-secret-test")

            with self.assertRaises(ValueError):
                s.update(ai_provider="unknown")
            with self.assertRaises(ValueError):
                s.update(ai_base_url="ftp://127.0.0.1/v1")
            with self.assertRaises(ValueError):
                s.update(ai_allow_cloud="true")  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                s.update(reminders_shortcut_name="   ")


class TestContextualAI(unittest.TestCase):
    def test_cloud_guard_and_stub_openai_compatible(self) -> None:
        secret = "sk-unit-test-999"
        cloud_settings = AppSettings(None)
        cloud_settings.update(
            ai_provider="openai-compatible",
            ai_base_url="https://api.example.com/v1",
            ai_model="gpt-test",
            ai_allow_cloud=False,
            ai_api_key=secret,
        )
        with self.assertRaises(PermissionError):
            call_openai_compatible(cloud_settings, "sys", "usr")

        seen_auth: list[str] = []
        mode = {"fail": False}

        class StubHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_POST(self) -> None:
                seen_auth.append(self.headers.get("Authorization") or "")
                length = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(length)
                if mode["fail"]:
                    raw = f"upstream error echoing {secret}".encode("utf-8")
                    self.send_response(500)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                resp = {
                    "model": "stub-model",
                    "choices": [
                        {
                            "message": {
                                "content": '```json\n{"answer": "Meet Friday at 3pm", "citations": ["STZ-1"]}\n```'
                            }
                        }
                    ],
                }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            local_settings = AppSettings(None)
            local_settings.update(
                ai_provider="openai-compatible",
                ai_base_url=f"http://127.0.0.1:{port}/v1",
                ai_model="stub-model",
                ai_allow_cloud=False,
                ai_api_key=secret,
            )
            res = call_openai_compatible(local_settings, "sys", "usr")
            self.assertEqual(seen_auth[-1], f"Bearer {secret}")
            self.assertEqual(res["data_json"]["answer"], "Meet Friday at 3pm")

            mode["fail"] = True
            with self.assertRaises(RuntimeError) as ctx_err:
                call_openai_compatible(local_settings, "sys", "usr")
            self.assertNotIn(secret, str(ctx_err.exception))
            self.assertIn("[REDACTED]", str(ctx_err.exception))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_all_9_targets_all_5_actions_and_priority_annotations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fix = _build_synthetic_fixture(Path(tmp))
            vault_dir = fix["vault_dir"]
            chat_dm = fix["chat_dm"]
            img_sha = fix["img_sha"]

            # Add target-specific annotation + owning-chat annotation
            create_user_annotation(
                vault_dir,
                target_type="message",
                target_key="STZ-1",
                chat_jid=chat_dm,
                kind="correction",
                note_text="Actually moved to 4pm",
            )
            create_user_annotation(
                vault_dir,
                target_type="chat",
                target_key=chat_dm,
                kind="context",
                note_text="Alice prefers Central Cafe",
            )

            targets = [
                ("message", "STZ-1", {"chat_jid": chat_dm}),
                ("media", img_sha, {}),
                ("chat", chat_dm, {}),
                ("receipt", "STZ-3", {"chat_jid": chat_dm, "window_key": "2025-02"}),
                ("action", "STZ-1", {"chat_jid": chat_dm, "window_key": "2025-02"}),
                ("minutes", "2025-02", {"chat_jid": chat_dm}),
                ("topic", "project-alpha", {}),
                ("briefing", "project-alpha|2025-02", {}),
                ("profile", chat_dm, {}),
            ]
            self.assertEqual([t[0] for t in targets], list(ANNOTATION_TARGET_TYPES))

            with LayeredVaultReader(vault_dir) as reader:
                for ttype, tkey, kw in targets:
                    ctx = resolve_target_context(
                        reader, vault_dir, target_type=ttype, target_key=tkey, **kw
                    )
                    self.assertEqual(ctx["target_type"], ttype)
                    self.assertTrue(ctx["context_text"])
                    self.assertIsNotNone(ctx["structured_item"], f"Missing structured_item for {ttype}")

            # Verify message target pulls both message annotation and owning chat annotation
            with LayeredVaultReader(vault_dir) as reader:
                msg_ctx = resolve_target_context(
                    reader, vault_dir, target_type="message", target_key="STZ-1", chat_jid=chat_dm
                )
            self.assertEqual(len(msg_ctx["annotations"]), 2)
            _, usr_prompt = build_contextual_prompts("ask", msg_ctx, "When are we meeting?")
            self.assertIn("HIGHEST-PRIORITY USER NOTES & CORRECTIONS", usr_prompt)
            self.assertIn("Actually moved to 4pm", usr_prompt)
            self.assertIn("Alice prefers Central Cafe", usr_prompt)

            # Run all 5 actions with mocked provider_fn
            settings = AppSettings(None)
            mock_outputs = {
                "ask": '{"answer": "4pm at Central Cafe", "citations": ["STZ-1"]}',
                "summarize": '{"answer": "Meeting at 4pm", "key_points": ["Moved to 4pm"], "citations": ["STZ-1"]}',
                "extract_event": '{"title": "Coffee with Alice", "start": "2025-02-21T16:00", "end": null, "all_day": false, "location": "Central Cafe", "notes": "Updated time"}',
                "extract_task": '{"title": "Log cafe receipt", "due": "2025-02-21", "notes": "HKD 128.50"}',
                "extract_receipt": '{"merchant": "Merchant Cafe", "date": "2025-02-19", "currency": "HKD", "total": "128.50", "payer": "Alice Test", "category": "food", "summary": "Coffee"}',
            }
            for act in CONTEXTUAL_ACTIONS:
                out = run_contextual_action(
                    vault_dir,
                    None,
                    settings,
                    action=act,
                    target_type="message",
                    target_key="STZ-1",
                    chat_jid=chat_dm,
                    prompt="Help me",
                    provider_fn=lambda action, system_prompt, user_prompt: {
                        "text": mock_outputs[action]
                    },
                )
                self.assertTrue(out["ok"])
                self.assertEqual(out["action"], act)
                self.assertEqual(len(out["annotations_used"]), 2)
                if act == "extract_task":
                    self.assertIn("reminder_payload", out["result"])
                    self.assertIn("shortcuts://run-shortcut", out["result"]["reminder_payload"]["shortcut_url"])
                if act == "extract_event":
                    self.assertIn("/api/calendar/event.ics?", out["result"]["ics_url"])

        # extract_json_object sanity
        self.assertEqual(extract_json_object("<think>x</think>```json\n{\"a\": 1}\n```"), {"a": 1})
        self.assertIsNone(extract_json_object("no json here"))


class TestContextualAIHTTP(unittest.TestCase):
    def test_http_endpoints_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fix = _build_synthetic_fixture(root)
            vault_dir = fix["vault_dir"]
            chat_dm = fix["chat_dm"]

            # Local stub OpenAI-compatible server
            class StubLLM(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args) -> None:
                    return

                def do_POST(self) -> None:
                    length = int(self.headers.get("Content-Length") or "0")
                    _ = self.rfile.read(length)
                    raw = json.dumps(
                        {
                            "model": "local-stub",
                            "choices": [
                                {
                                    "message": {
                                        "content": '{"answer": "Meeting is at Central Cafe.", "citations": ["STZ-2"]}'
                                    }
                                }
                            ],
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            llm_srv = ThreadingHTTPServer(("127.0.0.1", 0), StubLLM)
            llm_thread = threading.Thread(target=llm_srv.serve_forever, daemon=True)
            llm_thread.start()

            settings = AppSettings(root / "settings.json")
            srv = create_server(
                vault_dir,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
            )
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                llm_port = llm_srv.server_address[1]

                # Settings GET/POST masking
                st, data = _http_json(f"{base}/api/settings")
                self.assertEqual(st, 200)
                self.assertNotIn("ai_api_key", data)
                self.assertFalse(data["ai_api_key_set"])

                st, data = _http_json(
                    f"{base}/api/settings",
                    method="POST",
                    body={
                        "ai_provider": "openai-compatible",
                        "ai_base_url": "https://api.example.com/v1",
                        "ai_api_key": "sk-http-secret",
                        "ai_allow_cloud": False,
                    },
                )
                self.assertEqual(st, 200)
                self.assertTrue(data["ai_api_key_set"])
                self.assertNotIn("ai_api_key", data)

                # Invalid settings rejected
                st, _ = _http_json(
                    f"{base}/api/settings", method="POST", body={"ai_provider": "bad"}
                )
                self.assertEqual(st, 400)

                # Cloud guard returns 403
                st, err = _http_json(
                    f"{base}/api/contextual-ai/run",
                    method="POST",
                    body={
                        "action": "ask",
                        "target_type": "message",
                        "target_key": "STZ-2",
                        "chat_jid": chat_dm,
                        "prompt": "Where?",
                    },
                )
                self.assertEqual(st, 403)
                self.assertIn("opt-in", err["error"].lower())

                # Annotations CRUD + FTS
                st, created = _http_json(
                    f"{base}/api/annotations",
                    method="POST",
                    body={
                        "target_type": "message",
                        "target_key": "STZ-2",
                        "chat_jid": chat_dm,
                        "kind": "context",
                        "note_text": "Central Cafe is on Queen's Road",
                        "tags": ["venue"],
                    },
                )
                self.assertEqual(st, 201)
                aid = created["id"]

                st, listed = _http_json(f"{base}/api/annotations?q=Queen")
                self.assertEqual(st, 200)
                self.assertEqual(len(listed["annotations"]), 1)

                st, upd = _http_json(
                    f"{base}/api/annotations/{aid}",
                    method="PUT",
                    body={"note_text": "Central Cafe is on Stanley Street", "kind": "correction"},
                )
                self.assertEqual(st, 200)
                self.assertEqual(upd["kind"], "correction")

                # Context endpoint
                qs = urllib.parse.urlencode(
                    {"target_type": "message", "target_key": "STZ-2", "chat_jid": chat_dm}
                )
                st, ctx = _http_json(f"{base}/api/contextual-ai/context?{qs}")
                self.assertEqual(st, 200)
                self.assertEqual(len(ctx["annotations"]), 1)
                self.assertNotIn("ai_api_key", ctx["provider"])

                # Switch to loopback stub server without touching ai_api_key (preserves key)
                st, upd_set = _http_json(
                    f"{base}/api/settings",
                    method="POST",
                    body={
                        "ai_provider": "openai-compatible",
                        "ai_base_url": f"http://127.0.0.1:{llm_port}/v1",
                        "ai_model": "local-stub",
                    },
                )
                self.assertEqual(st, 200)
                self.assertTrue(upd_set["ai_api_key_set"])

                st, run_res = _http_json(
                    f"{base}/api/contextual-ai/run",
                    method="POST",
                    body={
                        "action": "ask",
                        "target_type": "message",
                        "target_key": "STZ-2",
                        "chat_jid": chat_dm,
                        "prompt": "Where are we meeting?",
                    },
                )
                self.assertEqual(st, 200)
                self.assertTrue(run_res["ok"])
                self.assertFalse(run_res["is_cloud"])
                self.assertIn("Central Cafe", run_res["result"]["answer"])

                # Delete annotation
                st, del_res = _http_json(f"{base}/api/annotations/{aid}", method="DELETE")
                self.assertEqual(st, 200)
                self.assertTrue(del_res["deleted"])
                st, _ = _http_json(f"{base}/api/annotations/{aid}", method="DELETE")
                self.assertEqual(st, 404)

                # Calendar .ics download
                ics_qs = urllib.parse.urlencode({"title": "Coffee", "start": "2025-05-01"})
                with urllib.request.urlopen(f"{base}/api/calendar/event.ics?{ics_qs}", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.headers.get("Content-Type"), "text/calendar; charset=utf-8")
                    self.assertIn("event.ics", resp.headers.get("Content-Disposition", ""))
                    self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
                    self.assertIn(b"BEGIN:VEVENT", resp.read())

                st, _ = _http_json(f"{base}/api/calendar/event.ics?title=Bad")
                self.assertEqual(st, 400)

                # Static serving for contextual_ai.js + index.html includes
                with urllib.request.urlopen(f"{base}/contextual_ai.js", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn("javascript", resp.headers.get("Content-Type", ""))
                    js_body = resp.read().decode("utf-8")
                    self.assertIn("window.ContextualAI", js_body)

                with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    html_body = resp.read().decode("utf-8")
                    self.assertIn('src="/contextual_ai.js"', html_body)
                    self.assertIn('id="conv-ai-btn"', html_body)
                    self.assertIn('id="ai-settings-btn"', html_body)
            finally:
                srv.shutdown()
                srv.server_close()
                llm_srv.shutdown()
                llm_srv.server_close()

    def test_vault_query_param_and_js_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fix_a = _build_synthetic_fixture(root / "a")
            fix_b = _build_synthetic_fixture(root / "b")
            vault_a = fix_a["vault_dir"]
            vault_b = fix_b["vault_dir"]
            chat_dm = fix_a["chat_dm"]

            # Put a distinct annotation only in vault B
            create_user_annotation(
                vault_b,
                target_type="chat",
                target_key=chat_dm,
                chat_jid=chat_dm,
                kind="context",
                note_text="Vault B exclusive context note",
            )

            reg_path = root / "locations.json"
            srv = create_server(vault_a, host="127.0.0.1", port=0, registry_path=reg_path)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                # Register vault_b without activating it
                st, add_res = _http_json(
                    f"{base}/api/locations/add",
                    method="POST",
                    body={"path": str(vault_b), "set_active": False},
                )
                self.assertEqual(st, 200)
                vid_b = location_id_for_path(vault_b)
                self.assertEqual(add_res["location"]["id"], vid_b)

                # Default active vault A has 0 annotations; ?vault=<vid_b> returns vault B's note
                st, list_a = _http_json(f"{base}/api/annotations")
                self.assertEqual(st, 200)
                self.assertEqual(list_a["annotations"], [])

                st, list_b = _http_json(
                    f"{base}/api/annotations?vault={urllib.parse.quote(vid_b)}"
                )
                self.assertEqual(st, 200)
                self.assertEqual(len(list_b["annotations"]), 1)
                self.assertEqual(
                    list_b["annotations"][0]["note_text"],
                    "Vault B exclusive context note",
                )

                qs_b = urllib.parse.urlencode(
                    {"target_type": "chat", "target_key": chat_dm, "vault": vid_b}
                )
                st, ctx_b = _http_json(f"{base}/api/contextual-ai/context?{qs_b}")
                self.assertEqual(st, 200)
                self.assertEqual(len(ctx_b["annotations"]), 1)
                self.assertEqual(
                    ctx_b["annotations"][0]["note_text"],
                    "Vault B exclusive context note",
                )
            finally:
                srv.shutdown()
                srv.server_close()

        node = shutil.which("node")
        if node:
            for fname in ("contextual_ai.js", "app.js"):
                chk = subprocess.run(
                    [node, "--check", str(WEB_DIR / fname)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(chk.returncode, 0, f"node --check failed for {fname}: {chk.stderr}")

            script = (
                "const mod = require(process.argv[1]);"
                "const ics = mod.buildIcsUrl({title:'Coffee', due_or_start:'2025-05-01T15:00', location:'Cafe'});"
                "const bad = mod.buildIcsUrl({title:'Coffee', due_or_start:'next week'});"
                "const sc = mod.buildShortcutUrl({title:'Buy beans', due:'2025-05-02'}, 'Add WhatsApp Reminder');"
                "console.log(JSON.stringify({ics, bad, sc}));"
            )
            res = subprocess.run(
                [node, "-e", script, str(WEB_DIR / "contextual_ai.js")],
                capture_output=True,
                text=True,
                check=True,
            )
            out = json.loads(res.stdout.strip())
            self.assertIn("/api/calendar/event.ics?", out["ics"])
            self.assertIn("all_day=0", out["ics"])
            self.assertEqual(out["bad"], "")
            self.assertTrue(out["sc"].startswith("shortcuts://run-shortcut?name=Add%20WhatsApp%20Reminder"))

    def test_composite_key_lid_4part_matching_and_minutes_engine(self) -> None:
        from wa_vault.contextual_ai import _split_composite_key

        self.assertEqual(
            _split_composite_key("1234567890:1@lid:STZ-1", require_at_prefix=True),
            ("1234567890:1@lid", "STZ-1"),
        )
        self.assertEqual(
            _split_composite_key("999:0@s.whatsapp.net:MSG-9", require_at_prefix=True),
            ("999:0@s.whatsapp.net", "MSG-9"),
        )

        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "vault"
            chat_dm = "1234567890:1@lid"
            init_vault_db(vault)
            conn = connect_vault(vault)
            try:
                conn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type) VALUES (?, ?, 'dm')",
                    (chat_dm, "Alex"),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text) VALUES (?, ?, ?, 0, 0, ?)",
                    (chat_dm, "STZ-SHARED", 1738713600.0, "Two receipts and two actions here"),
                )
                conn.commit()
            finally:
                conn.close()

            init_enrich_db(vault)
            econn = connect_enrich(vault)
            try:
                # Two receipts sharing STZ-SHARED + one without stanza_id
                econn.execute(
                    """
                    INSERT INTO thread_enrichments (chat_jid, window_key, task, engine, lang, text, data_json, elapsed_ms, created_at)
                    VALUES (?, '2025-02', 'receipt', 'apple-fm-26', 'en', 'receipts', ?, 10, '2025-02-05T00:00:00Z')
                    """,
                    (
                        chat_dm,
                        json.dumps(
                            {
                                "receipts": [
                                    {"merchant": "Alpha Cafe", "date": "2025-02-05", "currency": "HKD", "total": 50.0, "stanza_id": "STZ-SHARED"},
                                    {"merchant": "Beta Bakery", "date": "2025-02-05", "currency": "HKD", "total": 80.0, "stanza_id": "STZ-SHARED"},
                                    {"merchant": "Gamma Books", "date": "2025-02-06", "currency": "HKD", "total": 120.0, "stanza_id": ""},
                                ]
                            }
                        ),
                    ),
                )
                # Two actions sharing STZ-SHARED + one without stanza_id
                econn.execute(
                    """
                    INSERT INTO thread_enrichments (chat_jid, window_key, task, engine, lang, text, data_json, elapsed_ms, created_at)
                    VALUES (?, '2025-02', 'actions', 'apple-fm-26', 'en', 'actions', ?, 10, '2025-02-05T00:00:00Z')
                    """,
                    (
                        chat_dm,
                        json.dumps(
                            {
                                "items": [
                                    {"kind": "task", "title": "Draft agenda", "stanza_id": "STZ-SHARED"},
                                    {"kind": "event", "title": "Client lunch", "due_or_start": "2025-02-10 12:30", "stanza_id": "STZ-SHARED"},
                                    {"kind": "reminder", "title": "Renew pass", "stanza_id": ""},
                                ]
                            }
                        ),
                    ),
                )
                # Two minutes engines for the same window
                for eng, txt in (("qwen3.6-35b-a3b-4bit", "Deep minutes"), ("apple-fm-26", "Fast minutes")):
                    econn.execute(
                        """
                        INSERT INTO thread_enrichments (chat_jid, window_key, task, engine, lang, text, data_json, elapsed_ms, created_at)
                        VALUES (?, '2025-02', 'minutes', ?, 'en', ?, ?, 10, '2025-02-05T00:00:00Z')
                        """,
                        (chat_dm, eng, txt, json.dumps({"title": txt, "summary": txt})),
                    )
                econn.commit()
            finally:
                econn.close()

            with LayeredVaultReader(vault, None) as reader:
                rcpt_b = resolve_target_context(
                    reader,
                    vault,
                    target_type="receipt",
                    target_key=f"{chat_dm}|2025-02|STZ-SHARED|Beta Bakery",
                    chat_jid=chat_dm,
                    window_key="2025-02",
                    stanza_id="STZ-SHARED",
                )
                self.assertEqual(rcpt_b["structured_item"]["merchant"], "Beta Bakery")

                rcpt_g = resolve_target_context(
                    reader,
                    vault,
                    target_type="receipt",
                    target_key=f"{chat_dm}|2025-02||Gamma Books",
                    chat_jid=chat_dm,
                    window_key="2025-02",
                )
                self.assertEqual(rcpt_g["structured_item"]["merchant"], "Gamma Books")

                act_lunch = resolve_target_context(
                    reader,
                    vault,
                    target_type="action",
                    target_key=f"{chat_dm}|2025-02|STZ-SHARED|Client lunch",
                    chat_jid=chat_dm,
                    window_key="2025-02",
                    stanza_id="STZ-SHARED",
                )
                self.assertEqual(act_lunch["structured_item"]["title"], "Client lunch")

                act_pass = resolve_target_context(
                    reader,
                    vault,
                    target_type="action",
                    target_key=f"{chat_dm}|2025-02||Renew pass",
                    chat_jid=chat_dm,
                    window_key="2025-02",
                )
                self.assertEqual(act_pass["structured_item"]["title"], "Renew pass")

                min_fast = resolve_target_context(
                    reader,
                    vault,
                    target_type="minutes",
                    target_key=f"{chat_dm}|2025-02",
                    chat_jid=chat_dm,
                    window_key="2025-02",
                    engine="apple-fm-26",
                )
                self.assertEqual(min_fast["structured_item"]["engine"], "apple-fm-26")

                min_default = resolve_target_context(
                    reader,
                    vault,
                    target_type="minutes",
                    target_key=f"{chat_dm}|2025-02",
                    chat_jid=chat_dm,
                    window_key="2025-02",
                )
                self.assertEqual(min_default["structured_item"]["engine"], "qwen3.6-35b-a3b-4bit")

    def test_minutes_and_briefing_subitem_selection_and_inheritance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "vault"
            chat_dm = "22222@s.whatsapp.net"
            init_vault_db(vault)
            conn = connect_vault(vault)
            try:
                conn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type) VALUES (?, ?, 'dm')",
                    (chat_dm, "Sam"),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text) VALUES (?, ?, ?, 0, 0, ?)",
                    (chat_dm, "STZ-KP1", 1738713600.0, "Confirmed vendor pricing for batch two"),
                )
                conn.commit()
            finally:
                conn.close()

            init_enrich_db(vault)
            econn = connect_enrich(vault)
            try:
                econn.execute(
                    """
                    INSERT INTO thread_enrichments (chat_jid, window_key, task, engine, lang, text, data_json, elapsed_ms, created_at)
                    VALUES (?, '2025-02', 'minutes', 'qwen3.6-35b-a3b-4bit', 'en', 'Full minutes text', ?, 12, '2025-02-06T00:00:00Z')
                    """,
                    (
                        chat_dm,
                        json.dumps(
                            {
                                "title": "Feb Sync",
                                "summary": "First summary line.\nSecond summary line.",
                                "key_points": [
                                    {"text": "Point zero", "stanza_ids": []},
                                    {"text": "Point one pricing", "stanza_ids": ["STZ-KP1"]},
                                ],
                                "decisions": [{"text": "Approve batch two"}],
                                "open_questions": ["Confirm delivery window?"],
                            }
                        ),
                    ),
                )
                econn.execute(
                    """
                    INSERT INTO topic_clusters (topic_id, engine, name, kind, summary, entities_json, data_json, elapsed_ms, created_at)
                    VALUES ('topic-alpha', 'qwen3.6-35b-a3b-4bit', 'Topic Alpha', 'project', 'Alpha summary', '[]', '{}', 10, '2025-02-06T00:00:00Z')
                    """
                )
                econn.execute(
                    """
                    INSERT INTO topic_chats (topic_id, engine, chat_jid, role, confidence)
                    VALUES ('topic-alpha', 'qwen3.6-35b-a3b-4bit', ?, 'primary', 0.9)
                    """,
                    (chat_dm,),
                )
                econn.execute(
                    """
                    INSERT INTO topic_briefings (topic_id, window_key, engine, lang, text, data_json, elapsed_ms, created_at)
                    VALUES ('topic-alpha', '2025-02', 'qwen3.6-35b-a3b-4bit', 'en', 'Briefing body', ?, 15, '2025-02-06T00:00:00Z')
                    """,
                    (
                        json.dumps(
                            {
                                "title": "Alpha Feb Briefing",
                                "summary": "Briefing line one.\nBriefing line two.",
                                "key_updates": [
                                    {
                                        "date": "2025-02-05",
                                        "text": "Vendor confirmed quote",
                                        "source_refs": [{"chat_jid": chat_dm, "stanza_id": "STZ-KP1"}],
                                    }
                                ],
                                "decisions": [{"text": "Proceed with quote"}],
                            }
                        ),
                    ),
                )
                econn.commit()
            finally:
                econn.close()

            create_user_annotation(
                vault,
                target_type="minutes",
                target_key=f"{chat_dm}|2025-02",
                chat_jid=chat_dm,
                kind="context",
                note_text="Parent minutes context note",
            )
            create_user_annotation(
                vault,
                target_type="briefing",
                target_key="topic-alpha|2025-02",
                kind="context",
                note_text="Parent briefing context note",
            )

            with LayeredVaultReader(vault, None) as reader:
                s0 = resolve_target_context(reader, vault, target_type="minutes", target_key=f"{chat_dm}|2025-02|summary|0", chat_jid=chat_dm, window_key="2025-02")
                s1 = resolve_target_context(reader, vault, target_type="minutes", target_key=f"{chat_dm}|2025-02|summary|1", chat_jid=chat_dm, window_key="2025-02")
                kp1 = resolve_target_context(reader, vault, target_type="minutes", target_key=f"{chat_dm}|2025-02|key_points|1", chat_jid=chat_dm, window_key="2025-02")
                dec0 = resolve_target_context(reader, vault, target_type="minutes", target_key=f"{chat_dm}|2025-02|decisions|0", chat_jid=chat_dm, window_key="2025-02")
                oq0 = resolve_target_context(reader, vault, target_type="minutes", target_key=f"{chat_dm}|2025-02|open_questions|0", chat_jid=chat_dm, window_key="2025-02")

                self.assertEqual(s0["structured_item"]["selected_text"], "First summary line.")
                self.assertEqual(s1["structured_item"]["selected_text"], "Second summary line.")
                self.assertEqual(kp1["structured_item"]["selected_text"], "Point one pricing")
                self.assertTrue(kp1["context_text"].startswith("Selected Minutes (Key Point)"))
                self.assertIn("Confirmed vendor pricing for batch two", kp1["context_text"])
                self.assertTrue(any(a["note_text"] == "Parent minutes context note" and a.get("inherited") for a in kp1["annotations"]))
                self.assertEqual(dec0["structured_item"]["selected_text"], "Approve batch two")
                self.assertEqual(oq0["structured_item"]["selected_text"], "Confirm delivery window?")

                bs0 = resolve_target_context(reader, vault, target_type="briefing", target_key="topic-alpha|2025-02|summary|0", window_key="2025-02")
                bu0 = resolve_target_context(reader, vault, target_type="briefing", target_key="topic-alpha|2025-02|key_updates|0", window_key="2025-02")
                bd0 = resolve_target_context(reader, vault, target_type="briefing", target_key="topic-alpha|2025-02|decisions|0", window_key="2025-02")

                self.assertEqual(bs0["structured_item"]["selected_text"], "Briefing line one.")
                self.assertEqual(bu0["structured_item"]["selected_text"], "Vendor confirmed quote")
                self.assertTrue(bu0["context_text"].startswith("Selected Briefing (Key Update)"))
                self.assertIn("Confirmed vendor pricing for batch two", bu0["context_text"])
                self.assertTrue(any(a["note_text"] == "Parent briefing context note" and a.get("inherited") for a in bu0["annotations"]))
                self.assertEqual(bd0["structured_item"]["selected_text"], "Proceed with quote")


if __name__ == "__main__":
    unittest.main()
