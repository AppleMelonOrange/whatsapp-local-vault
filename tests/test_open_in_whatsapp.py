"""Tests for the Open in WhatsApp Web & whatsapp:// feature."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest

from wa_vault.server import WEB_DIR


def _run_derive_in_node(cases: list[dict | None]) -> list[dict | None]:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node executable not available")
    app_js = str(WEB_DIR / "app.js")
    script = (
        "const { deriveWhatsAppLinks } = require(process.argv[1]);\n"
        "const cases = JSON.parse(process.argv[2]);\n"
        "process.stdout.write(JSON.stringify(cases.map((c) => deriveWhatsAppLinks(c))));\n"
    )
    res = subprocess.run(
        [node, "-e", script, app_js, json.dumps(cases)],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(res.stdout)


class OpenInWhatsAppTests(unittest.TestCase):
    def test_derive_whatsapp_links_variants(self) -> None:
        cases = [
            {
                "chat_jid": "6598765432@s.whatsapp.net",
                "phone_number": None,
                "display_name": "Alice",
            },
            {
                "chat_jid": "120363012345678901@g.us",
                "phone_number": "+65 9123 4567",
                "display_name": "Family Group",
            },
            {
                "chat_jid": "9988776655@lid",
                "phone_number": None,
                "display_name": "Unmapped Contact",
            },
            {
                "chat_jid": "9988776655@lid",
                "phone_number": "+65 9123 4567",
                "display_name": "Mapped Contact",
            },
            {
                "chat_jid": "120363012345678901@g.us",
                "phone_number": "+65 9123 4567",
                "display_name": "   ",
            },
            {
                "chat_jid": "12345;alert(1)@s.whatsapp.net",
                "phone_number": "not-a-phone",
            },
            {
                "chat_jid": "9988776655@lid",
                "phone_number": "1234",
            },
            {
                "chat_jid": "javascript:alert(1)@s.whatsapp.net",
                "phone_number": "<script>alert(1)</script>",
            },
            {
                "chat_jid": "",
                "phone_number": "",
                "display_name": "",
            },
            None,
        ]
        results = _run_derive_in_node(cases)

        self.assertEqual(
            results[0],
            {
                "mode": "direct",
                "digits": "6598765432",
                "displayName": "Alice",
                "web": "https://web.whatsapp.com/send?phone=6598765432",
                "app": "whatsapp://send?phone=6598765432",
            },
        )
        self.assertEqual(
            results[1],
            {
                "mode": "copy_open",
                "digits": "",
                "displayName": "Family Group",
                "web": "https://web.whatsapp.com/",
                "app": "whatsapp://",
            },
        )
        self.assertEqual(
            results[2],
            {
                "mode": "copy_open",
                "digits": "",
                "displayName": "Unmapped Contact",
                "web": "https://web.whatsapp.com/",
                "app": "whatsapp://",
            },
        )
        self.assertEqual(
            results[3],
            {
                "mode": "direct",
                "digits": "6591234567",
                "displayName": "Mapped Contact",
                "web": "https://web.whatsapp.com/send?phone=6591234567",
                "app": "whatsapp://send?phone=6591234567",
            },
        )
        for bad in results[4:]:
            self.assertIsNone(bad)

    def test_web_assets_syntax_and_shared_renderer_wiring(self) -> None:
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")

        self.assertIn('id="conv-wa-actions"', html)
        conv_actions_match = re.search(
            r'<div class="conv-actions">(.*?)</div>', html, re.DOTALL
        )
        self.assertIsNotNone(conv_actions_match)
        self.assertNotIn("conv-wa-actions", conv_actions_match.group(1))

        conv_footer_match = re.search(
            r'<footer[^>]*id="conv-footer"[^>]*class="conv-footer[^"]*"[^>]*>(.*?)</footer>',
            html,
            re.DOTALL,
        )
        self.assertIsNotNone(conv_footer_match)
        self.assertIn('id="conv-wa-actions"', conv_footer_match.group(1))
        self.assertNotIn("conv-extract-mini", html)
        self.assertNotIn("conv-footer-meta", html)
        self.assertNotIn("Additive read-only vault", html)
        self.assertNotIn("conv-extract-mini", js)
        self.assertNotIn("conv-footer-meta", css)
        self.assertIn("#conv-footer", js)

        self.assertIn("data-wa-actions", js)
        self.assertIn('"WhatsApp Web"', js)
        self.assertIn('"WhatsApp App"', js)
        self.assertIn('"Copy & Open Web"', js)
        self.assertIn('"Copy & Open App"', js)
        self.assertIn('"bar"', js)
        self.assertIn('"tiles"', js)
        self.assertGreaterEqual(js.count("renderWhatsAppActions("), 4)
        self.assertNotIn("onclick=", js.lower())
        self.assertEqual(js.count("execCommand("), 1)
        self.assertIn("display_name:", js)

        renderer_match = re.search(
            r"function renderWhatsAppActions\(.*?\n  \}\n", js, re.DOTALL
        )
        self.assertIsNotNone(renderer_match)
        renderer_body = renderer_match.group(0)
        self.assertIn("copyTextToClipboard(links.displayName)", renderer_body)
        self.assertIn("showToast(", renderer_body)
        self.assertIn('classList.add("hidden")', renderer_body)

        self.assertIn(".wa-handoff-bar", css)
        self.assertIn(".wa-handoff-tiles", css)

        node = shutil.which("node")
        if node:
            res = subprocess.run(
                [node, "--check", str(WEB_DIR / "app.js")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)


if __name__ == "__main__":
    unittest.main()
