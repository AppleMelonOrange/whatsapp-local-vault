"""Tests for the Open in WhatsApp Web & whatsapp:// feature."""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from wa_vault.server import WEB_DIR


def _run_derive_in_node(cases: list[dict]) -> list[dict]:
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
                "display_name": "Alice",
                "phone_number": None,
            },
            {
                "chat_jid": "120363012345678901@g.us",
                "display_name": "Family Group",
                "phone_number": "+65 9123 4567",
            },
            {
                "chat_jid": "9988776655@lid",
                "display_name": "Unmapped Contact",
                "phone_number": None,
            },
            {
                "chat_jid": "9988776655@lid",
                "display_name": "Mapped LID Contact",
                "phone_number": "+65 9123 4567",
            },
            {
                "chat_jid": "12345;alert(1)@s.whatsapp.net",
                "display_name": 'Weird "Name" <script>',
                "phone_number": "not-a-phone",
            },
            {
                "chat_jid": "9988776655@lid",
                "display_name": "Too Short",
                "phone_number": "1234",
            },
            {
                "chat_jid": "javascript:alert(1)@s.whatsapp.net",
                "display_name": "",
                "phone_number": "<script>alert(1)</script>",
            },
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
                "mode": "search",
                "digits": "",
                "displayName": "Family Group",
                "web": "https://web.whatsapp.com/",
                "app": "whatsapp://",
            },
        )
        self.assertEqual(
            results[2],
            {
                "mode": "search",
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
                "displayName": "Mapped LID Contact",
                "web": "https://web.whatsapp.com/send?phone=6591234567",
                "app": "whatsapp://send?phone=6591234567",
            },
        )
        for bad in results[4:]:
            self.assertEqual(bad["mode"], "search")
            self.assertEqual(bad["digits"], "")
            self.assertEqual(bad["web"], "https://web.whatsapp.com/")
            self.assertEqual(bad["app"], "whatsapp://")

    def test_web_assets_syntax_and_shared_renderer_wiring(self) -> None:
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

        self.assertIn('id="conv-wa-actions"', html)
        self.assertIn('data-wa-actions', js)
        self.assertGreaterEqual(js.count("renderWhatsAppActions("), 3)
        self.assertNotIn("onclick=", js.lower())

        node = shutil.which("node")
        if node:
            res = subprocess.run([node, "--check", str(WEB_DIR / "app.js")], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=res.stderr)


if __name__ == "__main__":
    unittest.main()
