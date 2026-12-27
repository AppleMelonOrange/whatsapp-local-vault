# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Desktop app settings and macOS LaunchAgent (Start at Login) SSOT helpers."""

from __future__ import annotations

import json
import os
import plistlib
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

from wa_vault.crypto import chmod_private

LAUNCH_AGENT_LABEL = "com.whatsappvault.app"
_BIND_MODE_TO_HOST = {
    "local": "127.0.0.1",
    "network": "0.0.0.0",
}


def default_settings_path() -> Path:
    """Return the OS-appropriate default desktop settings JSON path."""
    env_override = os.environ.get("WA_VAULT_SETTINGS", "").strip()
    if env_override:
        return Path(env_override).expanduser()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "WhatsAppVault" / "settings.json"
    xdg_config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg_config).expanduser() if xdg_config else (Path.home() / ".config")
    return base / "wa-vault" / "settings.json"


def default_launch_agent_path() -> Path:
    """Return the standard macOS per-user LaunchAgent plist path."""
    return Path.home() / "Library" / "LaunchAgents" / f"{LAUNCH_AGENT_LABEL}.plist"


def is_start_at_login_enabled(plist_path: Path | None = None) -> bool:
    """Return True iff the LaunchAgent plist exists on disk (SSOT)."""
    target = plist_path if plist_path is not None else default_launch_agent_path()
    return target.is_file()


def set_start_at_login(
    enabled: bool,
    program_args: list[str],
    plist_path: Path | None = None,
) -> bool:
    """Enable or disable macOS Start at Login via atomic LaunchAgent plist write/unlink."""
    target = plist_path if plist_path is not None else default_launch_agent_path()
    if not enabled:
        target.unlink(missing_ok=True)
        return False

    args = [str(a) for a in program_args if str(a).strip()]
    if not args:
        raise ValueError("program_args must contain at least one executable argument.")

    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "Label": LAUNCH_AGENT_LABEL,
        "ProgramArguments": args,
        "RunAtLoad": True,
        "KeepAlive": False,
    }
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".plist", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            plistlib.dump(payload, fh, fmt=plistlib.FMT_XML)
        chmod_private(tmp_path)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return True


def _validate_bind_mode(value: str) -> str:
    if value not in _BIND_MODE_TO_HOST:
        raise ValueError(f"bind_mode must be one of {tuple(_BIND_MODE_TO_HOST)}; got {value!r}")
    return value


def _validate_port(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 65535):
        raise ValueError(f"port must be an integer between 0 and 65535; got {value!r}")
    return value


def _validate_reminder_days(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 365):
        raise ValueError(f"backup_reminder_days must be an integer between 0 and 365; got {value!r}")
    return value


class AppSettings:
    """Thread-safe persistent desktop settings (bind mode, port, launch, sync, maintenance)."""

    def __init__(self, settings_path: Path | None = None) -> None:
        self.settings_path = settings_path
        self._lock = threading.RLock()
        self.bind_mode: str = "local"
        self.port: int = 8765
        self.open_browser_on_launch: bool = True
        self.desktop_auto_sync: bool = False
        self.backup_reminder_days: int = 14
        self._load()

    def _load(self) -> None:
        if self.settings_path is None or not self.settings_path.is_file():
            return
        try:
            raw = json.loads(self.settings_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(raw, dict):
            return
        if isinstance(raw.get("bind_mode"), str) and raw["bind_mode"] in _BIND_MODE_TO_HOST:
            self.bind_mode = raw["bind_mode"]
        raw_port = raw.get("port")
        if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 0 <= raw_port <= 65535:
            self.port = raw_port
        if isinstance(raw.get("open_browser_on_launch"), bool):
            self.open_browser_on_launch = raw["open_browser_on_launch"]
        if isinstance(raw.get("desktop_auto_sync"), bool):
            self.desktop_auto_sync = raw["desktop_auto_sync"]
        raw_days = raw.get("backup_reminder_days")
        if isinstance(raw_days, int) and not isinstance(raw_days, bool) and 0 <= raw_days <= 365:
            self.backup_reminder_days = raw_days

    def _save(self) -> None:
        if self.settings_path is None:
            return
        self.settings_path.parent.mkdir(parents=True, exist_ok=True)
        chmod_private(self.settings_path.parent, is_dir=True)
        payload = json.dumps(self.to_dict(), indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=".tmp_", suffix=".json", dir=str(self.settings_path.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            chmod_private(tmp_path)
            os.replace(tmp_path, self.settings_path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    def host(self) -> str:
        with self._lock:
            return _BIND_MODE_TO_HOST[self.bind_mode]

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "bind_mode": self.bind_mode,
                "port": self.port,
                "open_browser_on_launch": self.open_browser_on_launch,
                "desktop_auto_sync": self.desktop_auto_sync,
                "backup_reminder_days": self.backup_reminder_days,
            }

    def update(
        self,
        *,
        bind_mode: str | None = None,
        port: int | None = None,
        open_browser_on_launch: bool | None = None,
        desktop_auto_sync: bool | None = None,
        backup_reminder_days: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            new_bind_mode = (
                _validate_bind_mode(bind_mode) if bind_mode is not None else self.bind_mode
            )
            new_port = _validate_port(port) if port is not None else self.port
            new_open = (
                bool(open_browser_on_launch)
                if open_browser_on_launch is not None
                else self.open_browser_on_launch
            )
            new_auto_sync = (
                bool(desktop_auto_sync)
                if desktop_auto_sync is not None
                else self.desktop_auto_sync
            )
            new_reminder_days = (
                _validate_reminder_days(backup_reminder_days)
                if backup_reminder_days is not None
                else self.backup_reminder_days
            )
            self.bind_mode = new_bind_mode
            self.port = new_port
            self.open_browser_on_launch = new_open
            self.desktop_auto_sync = new_auto_sync
            self.backup_reminder_days = new_reminder_days
            self._save()
            return self.to_dict()
