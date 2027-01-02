"""Tests for iPhone viewport/lightbox scroll lock and pure-media People tab SSOT."""

from __future__ import annotations

import re
import shutil
import subprocess
import unittest

from wa_vault.server import WEB_DIR


def _extract_media_768_block(css: str) -> str:
    marker = "/* Responsive iPhone / Mobile UI (<= 768px) */"
    start = css.find(marker)
    assert start != -1, "Missing mobile <=768px media block marker"
    brace_open = css.find("{", start)
    assert brace_open != -1
    depth = 0
    for idx in range(brace_open, len(css)):
        ch = css[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return css[brace_open + 1 : idx]
    raise AssertionError("Unclosed @media (max-width: 768px) block")


def _extract_js_function(js: str, signature_prefix: str) -> str:
    start = js.find(signature_prefix)
    assert start != -1, f"Missing {signature_prefix}"
    body_match = re.search(r"\)\s*\{", js[start:])
    assert body_match is not None, f"Missing function body for {signature_prefix}"
    brace_open = start + body_match.end() - 1
    depth = 0
    for idx in range(brace_open, len(js)):
        ch = js[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return js[start : idx + 1]
    raise AssertionError(f"Unclosed JS function {signature_prefix}")


class MobileScrollAndPeopleViewTests(unittest.TestCase):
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

    def test_mobile_viewport_and_lightbox_scroll_lock_css(self) -> None:
        css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")

        root_rule = re.search(r":root\s*\{([^}]*)\}", css)
        self.assertIsNotNone(root_rule)
        self.assertIn("--app-height: 100vh;", root_rule.group(1))
        self.assertIn("--app-height: 100dvh;", root_rule.group(1))
        self.assertIn("--safe-left: 0px;", root_rule.group(1))
        self.assertIn("--safe-right: 0px;", root_rule.group(1))

        standalone_rule = re.search(
            r"@media\s*\(display-mode:\s*standalone\),\s*\(display-mode:\s*fullscreen\)\s*\{\s*:root\s*\{([^}]*)\}\s*\}",
            css,
        )
        self.assertIsNotNone(standalone_rule)
        self.assertIn("--app-height: 100vh;", standalone_rule.group(1))

        island_left = re.search(r':root\[data-island-side="left"\]\s*\{([^}]*)\}', css)
        self.assertIsNotNone(island_left)
        self.assertIn("--safe-left: env(safe-area-inset-left);", island_left.group(1))

        island_right = re.search(r':root\[data-island-side="right"\]\s*\{([^}]*)\}', css)
        self.assertIsNotNone(island_right)
        self.assertIn("--safe-right: env(safe-area-inset-right);", island_right.group(1))

        self.assertEqual(css.count("dvh"), 1)
        self.assertEqual(css.count("env(safe-area-inset-left)"), 1)
        self.assertEqual(css.count("env(safe-area-inset-right)"), 1)

        base_html = re.search(r"html,\s*body\s*\{([^}]*)\}", css)
        self.assertIsNotNone(base_html)
        self.assertIn("height: var(--app-height);", base_html.group(1))
        self.assertIn("overflow: hidden;", base_html.group(1))
        self.assertIn("overscroll-behavior: none;", base_html.group(1))

        app_shell = re.search(r"\n\.app-shell\s*\{([^}]*)\}", css)
        self.assertIsNotNone(app_shell)
        self.assertIn("height: 100%;", app_shell.group(1))

        base_rail = re.search(r"\n\.rail\s*\{([^}]*)\}", css)
        self.assertIsNotNone(base_rail)
        for prop in (
            "min-height: 0;",
            "overflow-y: auto;",
            "overflow-x: hidden;",
            "overscroll-behavior: contain;",
            "-webkit-overflow-scrolling: touch;",
            "touch-action: pan-y;",
            "var(--safe-left)",
            "env(safe-area-inset-bottom)",
        ):
            self.assertIn(prop, base_rail.group(1))

        switcher_popover = re.search(r"\n\.switcher-popover\s*\{([^}]*)\}", css)
        self.assertIsNotNone(switcher_popover)
        self.assertIn("var(--safe-left)", switcher_popover.group(1))

        base_rail_brand = re.search(r"\n\.rail-brand\s*\{([^}]*)\}", css)
        self.assertIsNotNone(base_rail_brand)
        self.assertIn("flex-shrink: 0;", base_rail_brand.group(1))

        base_rail_btn = re.search(r"\n\.rail-btn\s*\{([^}]*)\}", css)
        self.assertIsNotNone(base_rail_btn)
        self.assertIn("flex-shrink: 0;", base_rail_btn.group(1))

        mobile_block = _extract_media_768_block(css)
        mobile_html = re.search(r"\n\s*html\s*\{([^}]*)\}", mobile_block)
        self.assertIsNotNone(mobile_html)
        self.assertNotIn("position: fixed;", mobile_html.group(1))
        for prop in (
            "height: var(--app-height);",
            "overflow: hidden;",
            "overscroll-behavior: none;",
        ):
            self.assertIn(prop, mobile_html.group(1))

        mobile_body = re.search(r"\n\s*body\s*\{([^}]*)\}", mobile_block)
        self.assertIsNotNone(mobile_body)
        for prop in (
            "position: fixed;",
            "inset: 0;",
            "height: var(--app-height);",
            "overflow: hidden;",
            "overscroll-behavior: none;",
        ):
            self.assertIn(prop, mobile_body.group(1))

        mobile_info_drawer = re.search(
            r"/\* Info Drawer full-screen overlay \*/\s*#info-drawer\s*\{([^}]*)\}",
            mobile_block,
        )
        self.assertIsNotNone(mobile_info_drawer)
        self.assertIn("height: var(--app-height);", mobile_info_drawer.group(1))

        frame_rule = re.search(
            r"\.app-shell,\s*\.main-area,\s*\.view,\s*\.view\.active,\s*\.conversation-pane,\s*\.conversation-active,\s*\.chat-sidebar,\s*#info-drawer\s*\{([^}]*)\}",
            mobile_block,
        )
        self.assertIsNotNone(frame_rule)
        for prop in (
            "min-width: 0;",
            "min-height: 0;",
            "max-width: 100%;",
            "overflow: hidden;",
            "overscroll-behavior: none;",
        ):
            self.assertIn(prop, frame_rule.group(1))

        scroll_rule = re.search(
            r"\.panel-page,\s*#chat-list,\s*#messages-scroll,\s*\.info-body\s*\{([^}]*)\}",
            mobile_block,
        )
        self.assertIsNotNone(scroll_rule)
        for prop in (
            "overflow-y: auto;",
            "overflow-x: hidden;",
            "overscroll-behavior: contain;",
            "-webkit-overflow-scrolling: touch;",
            "touch-action: pan-y;",
        ):
            self.assertIn(prop, scroll_rule.group(1))

        rail_rule = re.search(r"\.rail\s*\{([^}]*)\}", mobile_block)
        self.assertIsNotNone(rail_rule)
        for prop in (
            "overflow-x: auto;",
            "overflow-y: hidden;",
            "overscroll-behavior: contain;",
            "touch-action: pan-x;",
        ):
            self.assertIn(prop, rail_rule.group(1))

        base_main_area = re.search(r"\n\.main-area\s*\{([^}]*)\}", css)
        self.assertIsNotNone(base_main_area)
        self.assertIn("padding-right: var(--safe-right);", base_main_area.group(1))

        lb_base = re.search(r"\n\.lightbox\s*\{([^}]*)\}", css)
        self.assertIsNotNone(lb_base)
        for prop in (
            "max-width: 100vw;",
            "box-sizing: border-box;",
            "overflow-x: hidden;",
            "overflow-y: auto;",
            "overscroll-behavior: contain;",
            "touch-action: pan-y;",
            "var(--safe-left)",
            "var(--safe-right)",
        ):
            self.assertIn(prop, lb_base.group(1))

        lb_close_base = re.search(r"\n\.lightbox-close\s*\{([^}]*)\}", css)
        self.assertIsNotNone(lb_close_base)
        self.assertIn("var(--safe-right)", lb_close_base.group(1))

        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        self.assertIn("resolveIslandSide", js)
        self.assertIn("syncIslandSide", js)
        self.assertIn("dataset.islandSide", js)

        lb_mobile_media = re.search(r"\.lightbox img,\s*\.lightbox video\s*\{([^}]*)\}", mobile_block)
        self.assertIsNotNone(lb_mobile_media)
        self.assertIn("max-width: 100%;", lb_mobile_media.group(1))
        self.assertNotIn("96vw", lb_mobile_media.group(1))

        self.assertIn(".lightbox-vc-grid {\n    grid-template-columns: 1fr;\n  }", mobile_block)

    def test_people_tab_is_pure_media_and_triage_ssot_in_media_gallery(self) -> None:
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")

        self.assertNotIn("updatePeopleCardElementInPlace", js)
        self.assertNotIn("data-people-check", js)
        self.assertNotIn("data-people-ignore", js)
        self.assertNotIn("#view-people.has-save-dock", css)
        self.assertNotIn(".people-media-card.is-queued", css)
        self.assertNotIn(".people-media-card.is-ignored", css)

        people_fn = _extract_js_function(js, "function renderPersonMediaGrid(")
        for forbidden in (
            "media-card-check",
            "media-card-ignore-btn",
            "renderPhotosStatusBadge",
            "is-queued",
            "is-ignored",
            "triageEnabled",
        ):
            self.assertNotIn(forbidden, people_fn)

        lb_bar_fn = _extract_js_function(js, "function updateLightboxPhotosBar(")
        self.assertIn("item.triageEnabled !== true", lb_bar_fn)

        lb_vc_fn = _extract_js_function(js, "function updateLightboxVisualCompare(")
        self.assertIn("item?.triageEnabled !== true", lb_vc_fn)

        media_grid_fn = _extract_js_function(js, "function renderMediaGalleryGrid(")
        self.assertIn("triageEnabled: true", media_grid_fn)
        self.assertEqual(js.count("triageEnabled: true"), 1)

        bulk_fn = _extract_js_function(js, "function renderMediaBulkBar(")
        self.assertIn('const showView = state.view === "media";', bulk_fn)
        self.assertNotIn("people", bulk_fn)

        switch_fn = _extract_js_function(js, "function switchView(")
        self.assertNotIn('viewName !== "people"', switch_fn)
        people_branch = re.search(r'if \(viewName === "people"\)\s*\{([^}]*)\}', switch_fn)
        self.assertIsNotNone(people_branch)
        self.assertNotIn("loadPhotosSyncStatus", people_branch.group(1))

        sync_status_fn = _extract_js_function(js, "async function loadPhotosSyncStatus(")
        self.assertNotIn('state.view === "people"', sync_status_fn)

        sync_triage_fn = _extract_js_function(js, "function syncTriageStateAcrossViews(")
        self.assertNotIn("personMediaItems", sync_triage_fn)


if __name__ == "__main__":
    unittest.main()
