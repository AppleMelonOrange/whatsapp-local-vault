# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Desktop server lifecycle controller and optional macOS menu-bar UI."""

from __future__ import annotations

import errno
import sys
import threading
import webbrowser
from http.server import ThreadingHTTPServer
from pathlib import Path

from wa_vault.desktop_sync import launch_whatsapp_desktop
from wa_vault.locations import default_registry_path
from wa_vault.server import create_server, discover_network_ips
from wa_vault.settings import (
    AppSettings,
    default_settings_path,
    is_start_at_login_enabled,
    set_start_at_login,
)


def _launch_agent_program_args() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "-m", "wa_vault.app_entry"]


class DesktopServerController:
    """Headless-testable controller owning HTTP server thread and AppSettings."""

    def __init__(
        self,
        *,
        settings: AppSettings | None = None,
        settings_path: Path | None = None,
        registry_path: Path | None = None,
        vault_dir: Path | None = None,
    ) -> None:
        self.settings = (
            settings
            if settings is not None
            else AppSettings(settings_path if settings_path is not None else default_settings_path())
        )
        self.registry_path = registry_path if registry_path is not None else default_registry_path()
        self.vault_dir = vault_dir
        self._lock = threading.RLock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def is_running(self) -> bool:
        with self._lock:
            return self._server is not None and self._thread is not None and self._thread.is_alive()

    def start(self) -> str:
        with self._lock:
            if self._server is not None:
                return self.local_url()
            host = self.settings.host()
            port = self.settings.port
            try:
                server = create_server(
                    self.vault_dir,
                    host=host,
                    port=port,
                    registry_path=self.registry_path,
                    settings=self.settings,
                    start_auto_enrich=True,
                )
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE or port == 0:
                    raise
                server = None
                for fallback_port in range(port + 1, min(port + 11, 65536)):
                    try:
                        server = create_server(
                            self.vault_dir,
                            host=host,
                            port=fallback_port,
                            registry_path=self.registry_path,
                            settings=self.settings,
                            start_auto_enrich=True,
                        )
                        break
                    except OSError as fb_exc:
                        if fb_exc.errno != errno.EADDRINUSE:
                            raise
                if server is None:
                    server = create_server(
                        self.vault_dir,
                        host=host,
                        port=0,
                        registry_path=self.registry_path,
                        settings=self.settings,
                        start_auto_enrich=True,
                    )
            if self.settings.desktop_auto_sync:
                vault_app = getattr(server, "vault_app", None)
                if vault_app is not None and vault_app.vault_dir is not None:
                    mgr = vault_app.get_desktop_sync(vault_app.vault_dir)
                    if mgr is not None:
                        mgr.set_enabled(True)
            thread = threading.Thread(
                target=server.serve_forever,
                name="wa-vault-http",
                daemon=True,
            )
            self._server = server
            self._thread = thread
            thread.start()
            return self.local_url()

    def sync_desktop_now(self) -> bool:
        """Trigger a background live Mac WhatsApp Desktop snapshot sync for the active vault."""
        with self._lock:
            server = self._server
        if server is None:
            return False
        vault_app = getattr(server, "vault_app", None)
        if vault_app is None or vault_app.vault_dir is None:
            return False
        mgr = vault_app.get_desktop_sync(vault_app.vault_dir)
        if mgr is None:
            return False

        def _bg() -> None:
            try:
                mgr.sync_now(force=True)
            except Exception:
                pass

        threading.Thread(target=_bg, name="wa-vault-desktop-sync-once", daemon=True).start()
        return True

    def stop(self) -> None:
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
        if server is None:
            return
        try:
            vault_app = getattr(server, "vault_app", None)
            if vault_app is not None:
                vault_app.cancel_all()
        finally:
            try:
                server.shutdown()
            finally:
                server.server_close()
            if thread is not None and thread.is_alive():
                thread.join(timeout=5.0)

    def restart(self) -> str:
        with self._lock:
            self.stop()
            return self.start()

    def set_bind_mode(self, mode: str) -> str:
        with self._lock:
            self.settings.update(bind_mode=mode)
            return self.restart()

    def bound_port(self) -> int:
        with self._lock:
            if self._server is not None:
                return int(self._server.server_address[1])
            return self.settings.port

    def bind_mode(self) -> str:
        return self.settings.bind_mode

    def local_url(self) -> str:
        return f"http://127.0.0.1:{self.bound_port()}"

    def lan_urls(self) -> list[str]:
        port = self.bound_port()
        return [f"http://{ip}:{port}" for ip in discover_network_ips()]


def _status_text(controller: DesktopServerController) -> str:
    mode_label = "LAN & VPN" if controller.bind_mode() == "network" else "This Mac Only"
    return f"WhatsApp Vault · :{controller.bound_port()} ({mode_label})"


def run_macos_menubar(
    controller: DesktopServerController,
    *,
    open_browser: bool = True,
    launch_whatsapp: bool = True,
) -> None:
    """Launch the macOS menu-bar status item and run NSApplication event loop."""
    if sys.platform != "darwin":
        raise RuntimeError("macOS menu-bar mode is only supported on macOS.")
    try:
        import AppKit  # type: ignore[import-not-found]
        import Foundation  # type: ignore[import-not-found]
        import objc  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "PyObjC (pyobjc-framework-Cocoa) is required for macOS menu-bar mode."
        ) from exc

    class _MenuDelegate(Foundation.NSObject):
        @objc.python_method
        def configure(self, ctrl: DesktopServerController, status_item) -> None:
            self._ctrl = ctrl
            self._status_item = status_item
            self._status_item_menu = None
            self._lan_item = None
            self._login_item = None

        @objc.python_method
        def refreshMenuState(self) -> None:
            if self._status_item_menu is not None:
                self._status_item_menu.setTitle_(_status_text(self._ctrl))
            if self._lan_item is not None:
                state = (
                    AppKit.NSControlStateValueOn
                    if self._ctrl.bind_mode() == "network"
                    else AppKit.NSControlStateValueOff
                )
                self._lan_item.setState_(state)
            if self._login_item is not None:
                state = (
                    AppKit.NSControlStateValueOn
                    if is_start_at_login_enabled()
                    else AppKit.NSControlStateValueOff
                )
                self._login_item.setState_(state)

        def applicationShouldHandleReopen_hasVisibleWindows_(self, _sender, _flag) -> bool:
            webbrowser.open(self._ctrl.local_url())
            return True

        def openBrowser_(self, _sender) -> None:
            webbrowser.open(self._ctrl.local_url())

        def syncDesktopNow_(self, _sender) -> None:
            self._ctrl.sync_desktop_now()

        def copyLanUrl_(self, _sender) -> None:
            lan = self._ctrl.lan_urls()
            url = lan[0] if lan else self._ctrl.local_url()
            pb = AppKit.NSPasteboard.generalPasteboard()
            pb.clearContents()
            pb.setString_forType_(url, AppKit.NSPasteboardTypeString)

        def toggleLanAccess_(self, _sender) -> None:
            next_mode = "local" if self._ctrl.bind_mode() == "network" else "network"
            self._ctrl.set_bind_mode(next_mode)
            self.refreshMenuState()

        def toggleStartAtLogin_(self, _sender) -> None:
            enabled = not is_start_at_login_enabled()
            set_start_at_login(enabled, _launch_agent_program_args())
            self.refreshMenuState()

        def quitApp_(self, _sender) -> None:
            self._ctrl.stop()
            AppKit.NSApplication.sharedApplication().terminate_(None)

    controller.start()
    if launch_whatsapp:
        threading.Thread(
            target=launch_whatsapp_desktop,
            kwargs={"background": True},
            daemon=True,
            name="launch-whatsapp-desktop",
        ).start()

    ns_app = AppKit.NSApplication.sharedApplication()
    ns_app.setActivationPolicy_(AppKit.NSApplicationActivationPolicyAccessory)

    status_bar = AppKit.NSStatusBar.systemStatusBar()
    status_item = status_bar.statusItemWithLength_(AppKit.NSVariableStatusItemLength)
    button = status_item.button()
    if button is not None:
        img = None
        if hasattr(AppKit.NSImage, "imageWithSystemSymbolName_accessibilityDescription_"):
            img = AppKit.NSImage.imageWithSystemSymbolName_accessibilityDescription_(
                "lock.shield", "WhatsApp Vault"
            )
        if img is not None:
            img.setTemplate_(True)
            button.setImage_(img)
        else:
            button.setTitle_("WV")
        button.setToolTip_("WhatsApp Vault")

    delegate = _MenuDelegate.alloc().init()
    delegate.configure(controller, status_item)
    ns_app.setDelegate_(delegate)
    menu = AppKit.NSMenu.alloc().init()

    status_menu_item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
        _status_text(controller), None, ""
    )
    status_menu_item.setEnabled_(False)
    menu.addItem_(status_menu_item)

    open_item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
        "Open in Browser", "openBrowser:", ""
    )
    open_item.setTarget_(delegate)
    menu.addItem_(open_item)

    sync_item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
        "Sync Mac Desktop Now", "syncDesktopNow:", ""
    )
    sync_item.setTarget_(delegate)
    menu.addItem_(sync_item)

    copy_item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
        "Copy iPhone / LAN URL", "copyLanUrl:", ""
    )
    copy_item.setTarget_(delegate)
    menu.addItem_(copy_item)

    menu.addItem_(AppKit.NSMenuItem.separatorItem())

    lan_item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
        "Allow LAN / VPN Access (iPhone)", "toggleLanAccess:", ""
    )
    lan_item.setTarget_(delegate)
    menu.addItem_(lan_item)

    login_item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
        "Start at Login", "toggleStartAtLogin:", ""
    )
    login_item.setTarget_(delegate)
    menu.addItem_(login_item)

    menu.addItem_(AppKit.NSMenuItem.separatorItem())

    quit_item = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
        "Quit WhatsApp Vault", "quitApp:", "q"
    )
    quit_item.setTarget_(delegate)
    menu.addItem_(quit_item)

    delegate._status_item_menu = status_menu_item
    delegate._lan_item = lan_item
    delegate._login_item = login_item
    delegate.refreshMenuState()

    status_item.setMenu_(menu)

    if open_browser and controller.settings.open_browser_on_launch:
        webbrowser.open(controller.local_url())

    try:
        ns_app.run()
    finally:
        controller.stop()
