"""Tests for Go-to-message Back navigation (iPhone back, iOS Safari swipe-back, desktop pill)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest

from wa_vault.server import WEB_DIR


def _run_node(script: str, payload: object) -> object:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node executable not available")
    app_js = str(WEB_DIR / "app.js")
    res = subprocess.run(
        [node, "-e", script, app_js, json.dumps(payload)],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(res.stdout)


class GoToMessageBackNavTests(unittest.TestCase):
    def test_app_js_syntax(self) -> None:
        node = shutil.which("node")
        if not node:
            raise unittest.SkipTest("node executable not available")
        res = subprocess.run(
            [node, "--check", str(WEB_DIR / "app.js")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_derive_jump_return_label(self) -> None:
        cases = [
            {"label": "Custom", "view": "media"},
            {"view": "topics", "activeTopicId": "topic-1", "topicsMode": "topics"},
            {"view": "topics", "activeTopicId": None, "topicsMode": "profiles"},
            {"view": "topics", "activeTopicId": None, "topicsMode": "topics"},
            {"view": "chats", "infoOpen": True, "infoView": "media"},
            {"view": "chats", "infoOpen": True, "infoView": "starred"},
            {"view": "chats", "infoOpen": True, "infoView": "minutes"},
            {"view": "chats", "infoOpen": True, "infoView": "main"},
            {"view": "chats", "globalSearchMode": True, "mobileChatOpen": False},
            {"view": "chats", "globalSearchMode": True, "mobileChatOpen": True},
            {"view": "chats", "fromStanzaId": "stanza-123"},
            {"view": "chats"},
            {"view": "media"},
            {"view": "people"},
            {"view": "receipts"},
            {"view": "actions"},
            {"view": "storage"},
            {"view": "sources"},
            {"view": "locations"},
            {"view": "ai"},
            {"view": "unknown_view"},
            None,
        ]
        script = (
            "const { deriveJumpReturnLabel } = require(process.argv[1]);\n"
            "const cases = JSON.parse(process.argv[2]);\n"
            "process.stdout.write(JSON.stringify(cases.map((c) => deriveJumpReturnLabel(c))));\n"
        )
        results = _run_node(script, cases)
        expected = [
            "Custom",
            "Topic",
            "Profiles",
            "Topics",
            "Chat Media",
            "Starred",
            "Minutes",
            "Info",
            "Search",
            "Chats",
            "Previous",
            "Chats",
            "Media",
            "People",
            "Receipts",
            "Actions",
            "Storage",
            "Backups",
            "Locations",
            "AI",
            "Back",
            "Back",
        ]
        self.assertEqual(results, expected)

    def test_push_jump_return_frame_dedup_and_cap(self) -> None:
        script = (
            "const { pushJumpReturnFrame } = require(process.argv[1]);\n"
            "const p = JSON.parse(process.argv[2]);\n"
            "let stack = [];\n"
            "const steps = [];\n"
            "for (const item of p.origins) {\n"
            "  const res = pushJumpReturnFrame(stack, item, p.maxDepth);\n"
            "  stack = res.stack;\n"
            "  steps.push(res.frame);\n"
            "}\n"
            "process.stdout.write(JSON.stringify({ stack, steps }));\n"
        )
        payload = {
            "maxDepth": 3,
            "origins": [
                {
                    "id": 1,
                    "view": "receipts",
                    "scrollTop": -25,
                    "infoScrollTop": "bad",
                },
                {
                    "id": 2,
                    "view": "receipts",
                    "scrollTop": 420,
                    "infoScrollTop": 15,
                },
                {
                    "id": 3,
                    "view": "chats",
                    "chatJid": "111@s.whatsapp.net",
                    "fromStanzaId": "msg-a",
                    "mobileChatOpen": True,
                    "scrollTop": 100,
                },
                {
                    "id": 4,
                    "view": "chats",
                    "chatJid": "111@s.whatsapp.net",
                    "fromStanzaId": "msg-b",
                    "mobileChatOpen": True,
                    "scrollTop": 200,
                },
                {
                    "id": 5,
                    "view": "media",
                    "scrollTop": 900,
                },
            ],
        }
        out = _run_node(script, payload)
        stack = out["stack"]
        self.assertEqual(len(stack), 3)
        self.assertEqual([f["id"] for f in stack], [3, 4, 5])
        self.assertEqual(out["steps"][0]["scrollTop"], 0)
        self.assertEqual(out["steps"][0]["infoScrollTop"], 0)
        self.assertEqual(out["steps"][1]["id"], 2)
        self.assertEqual(out["steps"][1]["scrollTop"], 420)
        self.assertEqual(stack[0]["label"], "Previous")
        self.assertEqual(stack[2]["label"], "Media")

    def test_pop_jump_return_frames_after(self) -> None:
        script = (
            "const { popJumpReturnFramesAfter } = require(process.argv[1]);\n"
            "const p = JSON.parse(process.argv[2]);\n"
            "const origSnapshot = JSON.stringify(p.stack);\n"
            "const single = popJumpReturnFramesAfter(p.stack, 2);\n"
            "const multi = popJumpReturnFramesAfter(p.stack, 0);\n"
            "const noop = popJumpReturnFramesAfter(p.stack, 3);\n"
            "const mutated = JSON.stringify(p.stack) !== origSnapshot;\n"
            "process.stdout.write(JSON.stringify({ single, multi, noop, mutated }));\n"
        )
        stack = [
            {"id": 1, "view": "media", "label": "Media"},
            {"id": 2, "view": "chats", "label": "Previous"},
            {"id": 3, "view": "chats", "label": "Info"},
        ]
        out = _run_node(script, {"stack": stack})
        self.assertFalse(out["mutated"])
        self.assertEqual([f["id"] for f in out["single"]["stack"]], [1, 2])
        self.assertEqual(out["single"]["restoredFrame"]["id"], 3)
        self.assertEqual(out["multi"]["stack"], [])
        self.assertEqual(out["multi"]["restoredFrame"]["id"], 1)
        self.assertEqual([f["id"] for f in out["noop"]["stack"]], [1, 2, 3])
        self.assertIsNone(out["noop"]["restoredFrame"])

    def test_structural_parity_html_css_js(self) -> None:
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

        self.assertIn('id="mobile-chat-back-btn"', html)
        self.assertIn('id="mobile-chat-back-label"', html)
        self.assertIn('class="mobile-back-label"', html)

        self.assertIn(".mobile-back-btn.has-return-target", css)
        self.assertIn("#mobile-chat-back-btn.has-return-target", css)
        self.assertIn(".mobile-back-label", css)

        self.assertIn('window.addEventListener("popstate"', js)
        self.assertIn("popJumpReturnFramesAfter(", js)
        self.assertIn("pushJumpReturnFrame(", js)
        self.assertIn("captureAndPushJumpReturn(", js)
        self.assertIn("restoreJumpReturnFrame(", js)
        self.assertIn("navigateBackFromChat", js)
        self.assertIn("preserveReturnStack", js)

        # Ensure switchView consistently honors skipLoad for all non-chat views
        switch_match = re.search(
            r"function switchView\(viewName, opts = \{\}\)\s*\{(.*?)\n  \}",
            js,
            re.DOTALL,
        )
        self.assertIsNotNone(switch_match)
        switch_body = switch_match.group(1)
        skip_idx = switch_body.find("if (opts.skipLoad) return;")
        self.assertNotEqual(skip_idx, -1)
        for view in (
            "topics",
            "people",
            "media",
            "receipts",
            "actions",
            "storage",
            "sources",
            "locations",
            "ai",
        ):
            view_idx = switch_body.find(f'viewName === "{view}"')
            self.assertGreater(view_idx, skip_idx, f"{view} loader must come after skipLoad guard")

        # Ensure jumpToStanza passes preserveReturnStack: true to openChat
        jump_match = re.search(
            r"async function jumpToStanza\(stanzaId.*?\n  \}",
            js,
            re.DOTALL,
        )
        self.assertIsNotNone(jump_match)
        self.assertIn("preserveReturnStack: true", jump_match.group(0))


if __name__ == "__main__":
    unittest.main()
