"""Tests for desktop settings, LaunchAgent SSOT, network API, controller, and packaging."""

from __future__ import annotations

import json
import os
import plistlib
import re
import socket
import tempfile
import threading
import tomllib
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from wa_vault.menubar import DesktopServerController
from wa_vault.server import WEB_DIR, create_server, discover_network_ips, find_ffmpeg
from wa_vault.settings import (
    LAUNCH_AGENT_LABEL,
    AppSettings,
    default_settings_path,
    is_start_at_login_enabled,
    photos_library_id,
    set_start_at_login,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _http_get_json(url: str) -> tuple[int, dict]:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


class SettingsAndLaunchAgentTests(unittest.TestCase):
    def test_app_settings_defaults_persistence_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings_path = Path(tmp) / "nested" / "settings.json"
            s1 = AppSettings(settings_path)
            self.assertEqual(s1.bind_mode, "local")
            self.assertEqual(s1.host(), "127.0.0.1")
            self.assertEqual(s1.port, 8765)
            self.assertTrue(s1.open_browser_on_launch)

            updated = s1.update(
                bind_mode="network",
                port=8799,
                open_browser_on_launch=False,
            )
            self.assertEqual(
                updated,
                {
                    "bind_mode": "network",
                    "port": 8799,
                    "open_browser_on_launch": False,
                    "desktop_auto_sync": False,
                    "backup_reminder_days": 14,
                    "ai_provider": "apple-fm-26",
                    "ai_base_url": "",
                    "ai_model": "",
                    "ai_allow_cloud": False,
                    "ai_api_key": "",
                    "reminders_shortcut_name": "Add WhatsApp Reminder",
                    "enrich_auto_fast": True,
                    "enrich_auto_deep": "idle_ac",
                    "enrich_active_days": 60,
                    "enrich_idle_seconds": 300,
                    "enrich_coalesce_seconds": 900,
                    "enrich_fast_vlm_enabled": True,
                    "enrich_fast_vlm_lookback_days": 3,
                    "enrich_fast_vlm_max_blobs": 10,
                    "enrich_vlm_backfill_enabled": False,
                    "face_enrich_enabled": False,
                    "face_photos_source_mode": "ssh",
                    "face_photos_ssh_host": "",
                    "face_photos_library_path": "",
                    "face_match_threshold": 0.42,
                    "face_match_margin": 0.05,
                    "face_scan_scope_days": 0,
                    "photos_libraries": [],
                    "photos_sync_enabled": True,
                    "photos_sync_interval_s": 900,
                    "photos_import_album": "WhatsApp Vault",
                },
            )
            self.assertEqual(s1.host(), "0.0.0.0")
            self.assertTrue(settings_path.is_file())

            s2 = AppSettings(settings_path)
            self.assertEqual(s2.to_dict(), updated)
            self.assertEqual(s2.host(), "0.0.0.0")
            self.assertEqual(s2.effective_photos_libraries(), [])

            # Legacy face_photos_* fallback when photos_libraries is empty.
            s2.update(
                face_photos_source_mode="local",
                face_photos_library_path="/tmp/Legacy.photoslibrary/",
            )
            derived = s2.effective_photos_libraries()
            self.assertEqual(len(derived), 1)
            self.assertEqual(derived[0]["label"], "Legacy.photoslibrary")
            self.assertEqual(
                derived[0]["id"],
                photos_library_id("local", "", "/tmp/Legacy.photoslibrary"),
            )

            # Explicit photos_libraries overrides fallback, normalizes labels, and deduplicates by id.
            lib_a = {
                "mode": "local",
                "ssh_host": "",
                "library_path": "/tmp/LibA.photoslibrary/",
                "label": "",
            }
            lib_a_dup = {
                "mode": "local",
                "ssh_host": "",
                "library_path": "/tmp/LibA.photoslibrary",
                "label": "Duplicate",
            }
            lib_b = {
                "mode": "ssh",
                "ssh_host": "mac.local",
                "library_path": "/Users/test/Pictures/LibB.photoslibrary",
                "label": "Mini",
            }
            s2.update(
                photos_libraries=[lib_a, lib_a_dup, lib_b],
                photos_sync_enabled=False,
                photos_sync_interval_s=120,
                photos_import_album="",
            )
            s3 = AppSettings(settings_path)
            self.assertEqual(len(s3.photos_libraries), 2)
            self.assertEqual(s3.photos_libraries[0]["label"], "LibA.photoslibrary")
            self.assertEqual(s3.photos_libraries[1]["label"], "Mini")
            self.assertEqual(s3.effective_photos_libraries(), s3.photos_libraries)
            self.assertFalse(s3.photos_sync_enabled)
            self.assertEqual(s3.photos_sync_interval_s, 120)
            self.assertEqual(s3.photos_import_album, "")

            with self.assertRaises(ValueError):
                s2.update(bind_mode="public")
            with self.assertRaises(ValueError):
                s2.update(port=-1)
            with self.assertRaises(ValueError):
                s2.update(port=70000)
            with self.assertRaises(ValueError):
                s2.update(photos_sync_interval_s=30)
            with self.assertRaises(ValueError):
                s2.update(photos_sync_interval_s=90000)
            with self.assertRaises(ValueError):
                s2.update(photos_import_album="x" * 121)
            with self.assertRaises(ValueError):
                s2.update(photos_import_album="bad\nname")
            with self.assertRaises(ValueError):
                s2.update(photos_libraries=[{"mode": "ssh", "ssh_host": "", "library_path": "/tmp/a"}])
            with self.assertRaises(ValueError):
                s2.update(photos_libraries=[{"mode": "local", "ssh_host": "", "library_path": ""}])

    def test_default_settings_path_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            override = str(Path(tmp) / "custom_settings.json")
            with mock.patch.dict(os.environ, {"WA_VAULT_SETTINGS": override}):
                self.assertEqual(default_settings_path(), Path(override))

    def test_start_at_login_plist_ssot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plist_path = Path(tmp) / "LaunchAgents" / f"{LAUNCH_AGENT_LABEL}.plist"
            self.assertFalse(is_start_at_login_enabled(plist_path))

            res = set_start_at_login(
                True,
                ["/Applications/WhatsApp Vault.app/Contents/MacOS/WhatsApp Vault"],
                plist_path=plist_path,
            )
            self.assertTrue(res)
            self.assertTrue(is_start_at_login_enabled(plist_path))

            parsed = plistlib.loads(plist_path.read_bytes())
            self.assertEqual(parsed["Label"], LAUNCH_AGENT_LABEL)
            self.assertEqual(
                parsed["ProgramArguments"],
                ["/Applications/WhatsApp Vault.app/Contents/MacOS/WhatsApp Vault"],
            )
            self.assertIs(parsed["RunAtLoad"], True)
            self.assertIs(parsed["KeepAlive"], False)

            res_off = set_start_at_login(False, [], plist_path=plist_path)
            self.assertFalse(res_off)
            self.assertFalse(is_start_at_login_enabled(plist_path))
            self.assertFalse(plist_path.exists())


class NetworkAndFfmpegTests(unittest.TestCase):
    def test_find_ffmpeg_env_override_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_ffmpeg = Path(tmp) / "ffmpeg"
            fake_ffmpeg.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_ffmpeg.chmod(0o755)
            with mock.patch.dict(os.environ, {"WA_VAULT_FFMPEG": str(fake_ffmpeg)}):
                self.assertEqual(find_ffmpeg(), str(fake_ffmpeg))

        with mock.patch.dict(os.environ, {"WA_VAULT_FFMPEG": ""}):
            with mock.patch("wa_vault.server.shutil.which", return_value=None):
                with mock.patch("pathlib.Path.is_file", return_value=False):
                    self.assertIsNone(find_ffmpeg())

    def test_discover_network_ips_filters_loopback_and_link_local(self) -> None:
        ips = discover_network_ips()
        for ip in ips:
            self.assertFalse(ip.startswith("127."))
            self.assertFalse(ip.startswith("169.254."))

    def test_api_network_local_and_network_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = Path(tmp) / "locations.json"

            srv_local = create_server(None, host="127.0.0.1", port=0, registry_path=reg_path)
            t1 = threading.Thread(target=srv_local.serve_forever, daemon=True)
            t1.start()
            try:
                port1 = srv_local.server_address[1]
                code, payload = _http_get_json(f"http://127.0.0.1:{port1}/api/network")
                self.assertEqual(code, 200)
                self.assertEqual(payload["bind_host"], "127.0.0.1")
                self.assertEqual(payload["port"], port1)
                self.assertFalse(payload["network_enabled"])
                self.assertEqual(payload["local_url"], f"http://127.0.0.1:{port1}")
                self.assertIsInstance(payload["lan_urls"], list)
                self.assertIsInstance(payload["ffmpeg_available"], bool)
            finally:
                srv_local.shutdown()
                srv_local.server_close()
                t1.join(timeout=5)

            srv_net = create_server(None, host="0.0.0.0", port=0, registry_path=reg_path)
            t2 = threading.Thread(target=srv_net.serve_forever, daemon=True)
            t2.start()
            try:
                port2 = srv_net.server_address[1]
                code, payload = _http_get_json(f"http://127.0.0.1:{port2}/api/network")
                self.assertEqual(code, 200)
                self.assertEqual(payload["bind_host"], "0.0.0.0")
                self.assertEqual(payload["port"], port2)
                self.assertTrue(payload["network_enabled"])
                self.assertEqual(payload["local_url"], f"http://127.0.0.1:{port2}")
            finally:
                srv_net.shutdown()
                srv_net.server_close()
                t2.join(timeout=5)


class DesktopControllerTests(unittest.TestCase):
    def test_controller_start_port_busy_fallback_bind_switch_and_stop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings_path = Path(tmp) / "settings.json"
            registry_path = Path(tmp) / "locations.json"

            # Occupy a specific port on 127.0.0.1 to verify EADDRINUSE fallback.
            blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            busy_port = blocker.getsockname()[1]

            try:
                settings = AppSettings(settings_path)
                settings.update(bind_mode="local", port=busy_port, open_browser_on_launch=False)
                ctrl = DesktopServerController(
                    settings=settings,
                    registry_path=registry_path,
                    vault_dir=None,
                )
                url = ctrl.start()
                try:
                    self.assertTrue(ctrl.is_running())
                    self.assertNotEqual(ctrl.bound_port(), busy_port)
                    self.assertEqual(url, ctrl.local_url())
                    code, data = _http_get_json(f"{url}/api/network")
                    self.assertEqual(code, 200)
                    self.assertFalse(data["network_enabled"])
                finally:
                    blocker.close()

                # Switch bind mode to "network" -> restarts server cleanly on 0.0.0.0
                settings.update(port=0)
                new_url = ctrl.set_bind_mode("network")
                self.assertTrue(ctrl.is_running())
                self.assertEqual(ctrl.bind_mode(), "network")
                code2, data2 = _http_get_json(f"{new_url}/api/network")
                self.assertEqual(code2, 200)
                self.assertTrue(data2["network_enabled"])
                self.assertEqual(data2["bind_host"], "0.0.0.0")
            finally:
                ctrl.stop()
                self.assertFalse(ctrl.is_running())


class PackagingAndWebDomTests(unittest.TestCase):
    def test_pyproject_toml_package_data_and_scripts(self) -> None:
        data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        scripts = data["project"]["scripts"]
        self.assertEqual(scripts["wa-vault"], "wa_vault.cli:main")
        self.assertEqual(scripts["wa-vault-desktop"], "wa_vault.app_entry:main")

        opt_deps = data["project"]["optional-dependencies"]
        self.assertIn("macos", opt_deps)
        self.assertIn("build", opt_deps)

        pkg_data = data["tool"]["setuptools"]["package-data"]["wa_vault"]
        for pattern in ("web/*.html", "web/*.css", "web/*.js", "web/*.json", "web/*.svg", "web/*.png"):
            self.assertIn(pattern, pkg_data)

    def test_every_js_id_selector_exists_in_index_html(self) -> None:
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        html_ids = set(re.findall(r'id="([^"]+)"', html))
        js_id_selectors = set(re.findall(r'\$\(\s*"#([A-Za-z0-9_-]+)"\s*\)', js))
        missing = sorted(js_id_selectors - html_ids)
        self.assertEqual(missing, [], f"Missing IDs in index.html: {missing}")

    def test_open_chat_shows_loading_and_guards_stale_requests(self) -> None:
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
        start = js.index("async function openChat(")
        end = js.index("function createWaSvgIcon(")
        open_chat_src = js[start:end]
        loading_idx = open_chat_src.index("renderChatLoadingState(jid)")
        fetch_idx = open_chat_src.index("await api(")
        self.assertLess(loading_idx, fetch_idx)
        self.assertNotIn("chatAbortController", js)
        self.assertNotIn("infoAbortController", js)
        self.assertIn("seq !== chatLoadSeq || state.activeChatJid !== jid", open_chat_src)
        api_start = js.index("async function api(")
        api_end = js.index("function extractDomain(")
        api_src = js[api_start:api_end]
        self.assertIn('err.name === "TypeError"', api_src)
        self.assertIn("isGet", api_src)
        self.assertIn("chat-loading-state", js)
        self.assertIn(".chat-loading-state", css)
        self.assertIn(".loading-spinner", css)

    def test_server_handles_reset_keepalive_socket_cleanly(self) -> None:
        import struct

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault = root / "vault"
            vault.mkdir()
            srv = create_server(vault, host="127.0.0.1", port=0, registry_path=root / "loc.json")
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # Open a TCP socket and immediately RST it via SO_LINGER(1, 0).
                sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                sock.sendall(b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                sock.recv(4096)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                sock.close()

                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    payload = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(payload.get("ok"))
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
