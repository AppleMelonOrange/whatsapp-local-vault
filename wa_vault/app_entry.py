# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Desktop app entrypoint for `wa-vault-desktop` and PyInstaller `.app` bundle."""

from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path

from wa_vault.locations import default_registry_path
from wa_vault.menubar import DesktopServerController, run_macos_menubar
from wa_vault.server import serve
from wa_vault.settings import AppSettings, default_settings_path


def _log_startup_error(exc: BaseException) -> None:
    if sys.platform != "darwin":
        return
    try:
        log_path = Path.home() / "Library" / "Logs" / "WhatsAppVault.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write("--- Startup error ---\n")
            traceback.print_exception(type(exc), exc, exc.__traceback__, file=fh)
    except OSError:
        pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wa-vault-desktop",
        description="WhatsApp Vault desktop menu-bar server.",
    )
    parser.add_argument("--vault", default=None, help="Optional vault directory override.")
    parser.add_argument("--registry", default=None, help="Path to locations registry JSON.")
    parser.add_argument("--settings", default=None, help="Path to desktop settings JSON.")
    parser.add_argument("--port", type=int, default=None, help="Override HTTP port.")
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the browser on launch.",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run the HTTP server directly without the macOS menu-bar UI.",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    # Ignore macOS Finder LaunchServices flags such as -psn_0_...
    args, _unknown = parser.parse_known_args(argv)

    vault_dir = Path(args.vault).expanduser().resolve() if args.vault else None
    registry_path = (
        Path(args.registry).expanduser().resolve() if args.registry else default_registry_path()
    )
    settings_path = (
        Path(args.settings).expanduser().resolve() if args.settings else default_settings_path()
    )
    settings = AppSettings(settings_path)
    if args.port is not None:
        settings.update(port=args.port)

    if args.headless:
        serve(
            vault_dir,
            host=settings.host(),
            port=settings.port,
            registry_path=registry_path,
        )
        return

    controller = DesktopServerController(
        settings=settings,
        registry_path=registry_path,
        vault_dir=vault_dir,
    )
    try:
        run_macos_menubar(controller, open_browser=not args.no_browser)
    except BaseException as exc:
        if not isinstance(exc, (KeyboardInterrupt, SystemExit)):
            _log_startup_error(exc)
        raise


if __name__ == "__main__":
    main()
