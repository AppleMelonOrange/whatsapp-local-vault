# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Tests for Slice 5D: Web UI, menubar enrichment status/controls, and Fast/Deep pills."""

from __future__ import annotations

import json
import re
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from wa_vault.menubar import (
    DesktopServerController,
    _enrich_status_text,
    _is_auto_enrich_paused,
)
from wa_vault.schema import init_vault_db
from wa_vault.server import WEB_DIR, create_server
from wa_vault.settings import AppSettings


def _http_get(url: str) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, resp.read().decode("utf-8")


def _extract_js_function(source: str, func_name: str) -> str:
    marker = f"function {func_name}("
    start = source.find(marker)
    assert start != -1, f"Function {func_name} not found"
    next_fn = source.find("\n  function ", start + len(marker))
    if next_fn == -1:
        next_fn = source.find("\n  async function ", start + len(marker))
    return source[start:next_fn] if next_fn != -1 else source[start:]


class EnrichStatusTextTests(unittest.TestCase):
    def test_enrich_status_text_variants(self) -> None:
        self.assertEqual(_enrich_status_text(None), "Enrichment: Inactive")
        self.assertEqual(
            _enrich_status_text({"running": True, "running_tier": "fast"}),
            "Enrichment: Running Fast…",
        )
        self.assertEqual(
            _enrich_status_text({"running": True, "running_tier": "deep"}),
            "Enrichment: Running Deep…",
        )
        self.assertEqual(
            _enrich_status_text({"running": True, "active_tier": "deep"}),
            "Enrichment: Running Deep…",
        )
        self.assertEqual(
            _enrich_status_text({"running": True}),
            "Enrichment: Running…",
        )
        self.assertEqual(
            _enrich_status_text({"running": False, "pending": {"deep_total": 4}}, paused=False),
            "Enrichment: 4 Deep pending",
        )
        self.assertEqual(
            _enrich_status_text({"running": False, "pending": {"deep_total": 4}}, paused=True),
            "Enrichment: 4 Deep pending (paused)",
        )
        self.assertEqual(
            _enrich_status_text(
                {"running": False, "pending": {"deep": {"total": 7}}},
                paused=False,
            ),
            "Enrichment: 7 Deep pending",
        )
        self.assertEqual(
            _enrich_status_text({"running": False, "pending": {"deep_total": 0}}, paused=False),
            "Enrichment: Up to date",
        )
        self.assertEqual(
            _enrich_status_text({"running": False, "pending": {"deep_total": 0}}, paused=True),
            "Enrichment: Paused",
        )


class DesktopControllerEnrichTests(unittest.TestCase):
    def test_no_server_returns_safe_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = AppSettings(Path(tmp) / "settings.json")
            ctrl = DesktopServerController(
                settings=settings,
                registry_path=Path(tmp) / "locations.json",
                vault_dir=None,
            )
            self.assertIsNone(ctrl.enrich_status())
            self.assertEqual(
                ctrl.run_deep_enrich_now(),
                {"started": False, "reason": "no_vault"},
            )

    def test_active_server_enrich_status_run_and_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            vault_dir = tmp_path / "vault"
            vault_dir.mkdir(parents=True, exist_ok=True)
            init_vault_db(vault_dir)

            settings = AppSettings(tmp_path / "settings.json")
            settings.update(bind_mode="local", port=0, open_browser_on_launch=False)
            ctrl = DesktopServerController(
                settings=settings,
                registry_path=tmp_path / "locations.json",
                vault_dir=vault_dir,
            )
            ctrl.start()
            try:
                mgr = ctrl._active_enrich_manager()
                self.assertIsNotNone(mgr)

                st = ctrl.enrich_status()
                self.assertIsInstance(st, dict)
                self.assertIn("pending", st)
                self.assertFalse(st["running"])

                with mock.patch.object(
                    mgr,
                    "start_run",
                    return_value={"started": True, "tier": "deep", "bypass_gates": True},
                ) as run_mock:
                    res = ctrl.run_deep_enrich_now()
                    self.assertTrue(res["started"])
                    run_mock.assert_called_once_with(tier="deep", bypass_gates=True)

                # Initially active -> toggle pauses
                self.assertFalse(_is_auto_enrich_paused(ctrl.settings))
                paused = ctrl.toggle_auto_enrich()
                self.assertTrue(paused)
                self.assertFalse(ctrl.settings.enrich_auto_fast)
                self.assertEqual(ctrl.settings.enrich_auto_deep, "manual")

                # Toggling again resumes and wakes manager
                with mock.patch.object(mgr, "notify_vault_changed") as wake_mock:
                    paused_after = ctrl.toggle_auto_enrich()
                    self.assertFalse(paused_after)
                    self.assertTrue(ctrl.settings.enrich_auto_fast)
                    self.assertEqual(ctrl.settings.enrich_auto_deep, "idle_ac")
                    wake_mock.assert_called_once_with("menubar")
            finally:
                ctrl.stop()


class WebUiEnrichAssetsTests(unittest.TestCase):
    def test_index_html_has_enrich_pending_badge(self) -> None:
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="enrich-pending-badge"', html)
        self.assertIn('id="ai-settings-btn"', html)
        self.assertRegex(html, r'<button[^>]*id="ai-settings-btn"[^>]*data-view="ai"')
        self.assertIn('<section id="view-ai" class="view">', html)
        self.assertNotIn('id="enrich-open-settings-btn"', html)

        view_ai_match = re.search(
            r'<section id="view-ai" class="view">(.*?)</section>\s*<!-- RECEIPTS VIEW -->',
            html,
            re.DOTALL,
        )
        self.assertIsNotNone(view_ai_match)
        view_ai_html = view_ai_match.group(1)
        for card_id in (
            "enrich-status-card",
            "enrich-card-badge",
            "enrich-run-fast-btn",
            "enrich-run-deep-btn",
            "enrich-cancel-btn",
            "enrich-auto-toggle",
            "ai-settings-mount",
        ):
            self.assertIn(f'id="{card_id}"', view_ai_html)

        view_sources_match = re.search(
            r'<section id="view-sources" class="view">(.*?)</section>\s*<!-- STORAGE LOCATIONS VIEW -->',
            html,
            re.DOTALL,
        )
        self.assertIsNotNone(view_sources_match)
        self.assertNotIn('id="enrich-status-card"', view_sources_match.group(1))

    def test_contextual_ai_js_has_enrich_controls_and_routes(self) -> None:
        js = (WEB_DIR / "contextual_ai.js").read_text(encoding="utf-8")
        for removed in (
            "ctx-ai-settings-overlay",
            "ctx-enrich-status-text",
            "ctx-enrich-run-deep",
            "ctx-enrich-cancel",
            "enrichPollTimer",
            "/api/enrich/status",
            "/api/enrich/run",
            "/api/enrich/cancel",
        ):
            self.assertNotIn(removed, js)
        for key in (
            "enrich_auto_fast",
            "enrich_auto_deep",
            "enrich_active_days",
            "enrich_idle_seconds",
            "enrich_coalesce_seconds",
            "enrich_fast_vlm_enabled",
            "enrich_fast_vlm_lookback_days",
            "enrich_fast_vlm_max_blobs",
            "enrich_vlm_backfill_enabled",
        ):
            self.assertIn(key, js)
        for symbol in ("mountSettings", "loadSettings", "onOpenSettings", "onSettingsSaved"):
            self.assertIn(symbol, js)

    def test_app_js_defines_tier_pill_and_uses_across_all_5_surfaces(self) -> None:
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        self.assertIn("function renderTierPillHtml(item)", js)
        self.assertIn("Fast · Deep pending", js)
        for fn_name in (
            "renderProfilesList",
            "renderMinutesDrawerBody",
            "renderActionCardHtml",
            "renderReceiptCardHtml",
            "renderTopicBriefingSectionHtml",
        ):
            body = _extract_js_function(js, fn_name)
            self.assertIn("renderTierPillHtml(", body, f"Missing renderTierPillHtml in {fn_name}")

        # Verify AI tab enrichment card wiring and switchView("ai") vs switchView("sources").
        self.assertIn("enrich-card-badge", _extract_js_function(js, "applyEnrichStatusBadge"))
        switch_body = _extract_js_function(js, "switchView")
        ai_block = re.search(r'if \(viewName === "ai"\)\s*\{(.*?)\n    \}', switch_body, re.DOTALL)
        sources_block = re.search(r'if \(viewName === "sources"\)\s*\{(.*?)\n    \}', switch_body, re.DOTALL)
        self.assertIsNotNone(ai_block)
        self.assertIsNotNone(sources_block)
        self.assertIn("loadEnrichStatus()", ai_block.group(1))
        self.assertIn("loadSettings()", ai_block.group(1))
        self.assertNotIn("loadEnrichStatus()", sources_block.group(1))

        # Also verify every $("#id") in app.js still exists in index.html.
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        html_ids = set(re.findall(r'id="([^"]+)"', html))
        js_id_selectors = set(re.findall(r'\$\(\s*"#([A-Za-z0-9_-]+)"\s*\)', js))
        self.assertEqual(sorted(js_id_selectors - html_ids), [])

    def test_http_serves_web_assets_with_200(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = create_server(
                None,
                host="127.0.0.1",
                port=0,
                registry_path=Path(tmp) / "locations.json",
            )
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                port = srv.server_address[1]
                base = f"http://127.0.0.1:{port}"
                for asset_path, needle in (
                    ("/", "enrich-pending-badge"),
                    ("/app.js", "renderTierPillHtml"),
                    ("/contextual_ai.js", "mountSettings"),
                    ("/styles.css", ".badge-fast-pending"),
                ):
                    code, body = _http_get(f"{base}{asset_path}")
                    self.assertEqual(code, 200, f"GET {asset_path} returned {code}")
                    self.assertIn(needle, body)
            finally:
                srv.shutdown()
                srv.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
