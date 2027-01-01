# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Desktop app settings and macOS LaunchAgent (Start at Login) SSOT helpers."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import plistlib
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from wa_vault.crypto import chmod_private

LAUNCH_AGENT_LABEL = "com.whatsappvault.app"
_BIND_MODE_TO_HOST = {
    "local": "127.0.0.1",
    "network": "0.0.0.0",
}
AI_PROVIDERS: tuple[str, ...] = ("apple-fm-26", "mlx-local", "openai-compatible")
DEFAULT_REMINDERS_SHORTCUT = "Add WhatsApp Reminder"
ENRICH_AUTO_DEEP_MODES: tuple[str, ...] = ("idle_ac", "manual", "off")
FACE_PHOTOS_SOURCE_MODES: tuple[str, ...] = ("ssh", "local")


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


def is_loopback_url(url: str) -> bool:
    """Return True iff url is an http/https URL whose hostname resolves to loopback."""
    raw = str(url or "").strip()
    if not raw:
        return False
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.strip().lower()
    if host in {"127.0.0.1", "localhost", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_ai_provider(value: Any) -> str:
    if not isinstance(value, str) or value not in AI_PROVIDERS:
        raise ValueError(f"ai_provider must be one of {AI_PROVIDERS}; got {value!r}")
    return value


def _validate_ai_base_url(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError(f"ai_base_url must be a string; got {type(value).__name__}")
    cleaned = value.strip()
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"ai_base_url must be empty or an http/https URL with host; got {value!r}")
    return cleaned


def _validate_bool(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean; got {value!r}")
    return value


def _validate_shortcut_name(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("reminders_shortcut_name must be a non-empty string.")
    return value.strip()


def _validate_enrich_auto_deep(value: Any) -> str:
    if not isinstance(value, str) or value not in ENRICH_AUTO_DEEP_MODES:
        raise ValueError(
            f"enrich_auto_deep must be one of {ENRICH_AUTO_DEEP_MODES}; got {value!r}"
        )
    return value


def _clamp_int(name: str, value: Any, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer; got {value!r}")
    return max(lo, min(hi, value))


def _validate_int_range(name: str, value: Any, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (lo <= value <= hi):
        raise ValueError(f"{name} must be an integer between {lo} and {hi}; got {value!r}")
    return value


def _validate_float_range(name: str, value: Any, lo: float, hi: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number between {lo} and {hi}; got {value!r}")
    fval = float(value)
    if not math.isfinite(fval) or not (lo <= fval <= hi):
        raise ValueError(f"{name} must be between {lo} and {hi}; got {value!r}")
    return fval


def _validate_face_source_mode(value: Any) -> str:
    if not isinstance(value, str) or value not in FACE_PHOTOS_SOURCE_MODES:
        raise ValueError(
            f"face_photos_source_mode must be one of {FACE_PHOTOS_SOURCE_MODES}; got {value!r}"
        )
    return value


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_face_ssh_host(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError(f"face_photos_ssh_host must be a string; got {type(value).__name__}")
    if _has_control_chars(value) or any(ch.isspace() for ch in value):
        raise ValueError("face_photos_ssh_host must not contain whitespace or control characters.")
    if value.startswith("-"):
        raise ValueError("face_photos_ssh_host must not start with '-'.")
    return value


def _validate_face_library_path(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError(f"face_photos_library_path must be a string; got {type(value).__name__}")
    if _has_control_chars(value):
        raise ValueError("face_photos_library_path must not contain control characters or newlines.")
    return value.strip()


def photos_library_id(mode: str, ssh_host: str, library_path: str) -> str:
    """Return deterministic 16-hex ID for a Photos library (mode, ssh_host, library_path)."""
    norm_mode = _validate_face_source_mode(mode)
    norm_host = str(ssh_host or "").strip()
    norm_path = str(library_path or "").strip().rstrip("/")
    digest = hashlib.sha256(f"{norm_mode}\n{norm_host}\n{norm_path}".encode("utf-8")).hexdigest()
    return digest[:16]


def _default_library_label(library_path: str) -> str:
    trimmed = library_path.rstrip("/")
    if trimmed:
        name = Path(trimmed).name
        if name:
            return name
    return "Apple Photos"


def _validate_photos_libraries(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list):
        raise ValueError(f"photos_libraries must be a list; got {type(value).__name__}")
    out: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(value):
        if not isinstance(item, dict):
            raise ValueError(f"photos_libraries[{idx}] must be an object.")
        mode = _validate_face_source_mode(item.get("mode"))
        ssh_host = _validate_face_ssh_host(item.get("ssh_host", ""))
        if mode == "ssh" and not ssh_host:
            raise ValueError(f"photos_libraries[{idx}].ssh_host is required when mode is 'ssh'.")
        library_path = _validate_face_library_path(item.get("library_path", ""))
        if not library_path:
            raise ValueError(f"photos_libraries[{idx}].library_path must be non-empty.")
        raw_label = item.get("label", "")
        if raw_label is None:
            raw_label = ""
        if not isinstance(raw_label, str):
            raise ValueError(f"photos_libraries[{idx}].label must be a string.")
        if _has_control_chars(raw_label):
            raise ValueError(f"photos_libraries[{idx}].label must not contain control characters.")
        label = raw_label.strip() or _default_library_label(library_path)
        lib_id = photos_library_id(mode, ssh_host, library_path)
        if lib_id in seen_ids:
            continue
        seen_ids.add(lib_id)
        out.append(
            {
                "id": lib_id,
                "label": label,
                "mode": mode,
                "ssh_host": ssh_host,
                "library_path": library_path,
            }
        )
    return out


def _validate_photos_import_album(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError(f"photos_import_album must be a string; got {type(value).__name__}")
    if _has_control_chars(value):
        raise ValueError("photos_import_album must not contain control characters.")
    cleaned = value.strip()
    if len(cleaned) > 120:
        raise ValueError("photos_import_album must be at most 120 characters.")
    return cleaned


class AppSettings:
    """Thread-safe persistent desktop settings (bind mode, port, launch, sync, maintenance, AI)."""

    def __init__(self, settings_path: Path | None = None) -> None:
        self.settings_path = settings_path
        self._lock = threading.RLock()
        self.bind_mode: str = "local"
        self.port: int = 8765
        self.open_browser_on_launch: bool = True
        self.desktop_auto_sync: bool = False
        self.backup_reminder_days: int = 14
        self.ai_provider: str = "apple-fm-26"
        self.ai_base_url: str = ""
        self.ai_model: str = ""
        self.ai_allow_cloud: bool = False
        self.ai_api_key: str = ""
        self.reminders_shortcut_name: str = DEFAULT_REMINDERS_SHORTCUT
        self.enrich_auto_fast: bool = True
        self.enrich_auto_deep: str = "idle_ac"
        self.enrich_active_days: int = 60
        self.enrich_idle_seconds: int = 300
        self.enrich_coalesce_seconds: int = 900
        self.enrich_fast_vlm_enabled: bool = True
        self.enrich_fast_vlm_lookback_days: int = 3
        self.enrich_fast_vlm_max_blobs: int = 10
        self.enrich_vlm_backfill_enabled: bool = False
        self.face_enrich_enabled: bool = False
        self.face_photos_source_mode: str = "ssh"
        self.face_photos_ssh_host: str = ""
        self.face_photos_library_path: str = ""
        self.face_match_threshold: float = 0.42
        self.face_match_margin: float = 0.05
        self.face_scan_scope_days: int = 0
        self.photos_libraries: list[dict[str, str]] = []
        self.photos_sync_enabled: bool = True
        self.photos_sync_interval_s: int = 900
        self.photos_import_album: str = "WhatsApp Vault"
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
        if isinstance(raw.get("ai_provider"), str) and raw["ai_provider"] in AI_PROVIDERS:
            self.ai_provider = raw["ai_provider"]
        if isinstance(raw.get("ai_base_url"), str):
            try:
                self.ai_base_url = _validate_ai_base_url(raw["ai_base_url"])
            except ValueError:
                pass
        if isinstance(raw.get("ai_model"), str):
            self.ai_model = raw["ai_model"].strip()
        if isinstance(raw.get("ai_allow_cloud"), bool):
            self.ai_allow_cloud = raw["ai_allow_cloud"]
        if isinstance(raw.get("ai_api_key"), str):
            self.ai_api_key = raw["ai_api_key"].strip()
        if isinstance(raw.get("reminders_shortcut_name"), str) and raw["reminders_shortcut_name"].strip():
            self.reminders_shortcut_name = raw["reminders_shortcut_name"].strip()
        if isinstance(raw.get("enrich_auto_fast"), bool):
            self.enrich_auto_fast = raw["enrich_auto_fast"]
        if isinstance(raw.get("enrich_auto_deep"), str) and raw["enrich_auto_deep"] in ENRICH_AUTO_DEEP_MODES:
            self.enrich_auto_deep = raw["enrich_auto_deep"]
        for field_name, lo, hi in (
            ("enrich_active_days", 0, 3650),
            ("enrich_idle_seconds", 60, 3600),
            ("enrich_coalesce_seconds", 60, 7200),
            ("enrich_fast_vlm_lookback_days", 1, 30),
            ("enrich_fast_vlm_max_blobs", 1, 50),
        ):
            raw_val = raw.get(field_name)
            if isinstance(raw_val, int) and not isinstance(raw_val, bool):
                setattr(self, field_name, max(lo, min(hi, raw_val)))
        if isinstance(raw.get("enrich_fast_vlm_enabled"), bool):
            self.enrich_fast_vlm_enabled = raw["enrich_fast_vlm_enabled"]
        if isinstance(raw.get("enrich_vlm_backfill_enabled"), bool):
            self.enrich_vlm_backfill_enabled = raw["enrich_vlm_backfill_enabled"]
        if isinstance(raw.get("face_enrich_enabled"), bool):
            self.face_enrich_enabled = raw["face_enrich_enabled"]
        if "face_photos_source_mode" in raw:
            try:
                self.face_photos_source_mode = _validate_face_source_mode(raw["face_photos_source_mode"])
            except ValueError:
                pass
        if "face_photos_ssh_host" in raw:
            try:
                self.face_photos_ssh_host = _validate_face_ssh_host(raw["face_photos_ssh_host"])
            except ValueError:
                pass
        if "face_photos_library_path" in raw:
            try:
                self.face_photos_library_path = _validate_face_library_path(raw["face_photos_library_path"])
            except ValueError:
                pass
        if "face_match_threshold" in raw:
            try:
                self.face_match_threshold = _validate_float_range(
                    "face_match_threshold", raw["face_match_threshold"], 0.30, 0.70
                )
            except ValueError:
                pass
        if "face_match_margin" in raw:
            try:
                self.face_match_margin = _validate_float_range(
                    "face_match_margin", raw["face_match_margin"], 0.00, 0.25
                )
            except ValueError:
                pass
        if "face_scan_scope_days" in raw:
            try:
                self.face_scan_scope_days = _validate_int_range(
                    "face_scan_scope_days", raw["face_scan_scope_days"], 0, 3650
                )
            except ValueError:
                pass
        if "photos_libraries" in raw:
            try:
                self.photos_libraries = _validate_photos_libraries(raw["photos_libraries"])
            except ValueError:
                pass
        if isinstance(raw.get("photos_sync_enabled"), bool):
            self.photos_sync_enabled = raw["photos_sync_enabled"]
        if "photos_sync_interval_s" in raw:
            try:
                self.photos_sync_interval_s = _validate_int_range(
                    "photos_sync_interval_s", raw["photos_sync_interval_s"], 60, 86400
                )
            except ValueError:
                pass
        if "photos_import_album" in raw:
            try:
                self.photos_import_album = _validate_photos_import_album(raw["photos_import_album"])
            except ValueError:
                pass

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
                "ai_provider": self.ai_provider,
                "ai_base_url": self.ai_base_url,
                "ai_model": self.ai_model,
                "ai_allow_cloud": self.ai_allow_cloud,
                "ai_api_key": self.ai_api_key,
                "reminders_shortcut_name": self.reminders_shortcut_name,
                "enrich_auto_fast": self.enrich_auto_fast,
                "enrich_auto_deep": self.enrich_auto_deep,
                "enrich_active_days": self.enrich_active_days,
                "enrich_idle_seconds": self.enrich_idle_seconds,
                "enrich_coalesce_seconds": self.enrich_coalesce_seconds,
                "enrich_fast_vlm_enabled": self.enrich_fast_vlm_enabled,
                "enrich_fast_vlm_lookback_days": self.enrich_fast_vlm_lookback_days,
                "enrich_fast_vlm_max_blobs": self.enrich_fast_vlm_max_blobs,
                "enrich_vlm_backfill_enabled": self.enrich_vlm_backfill_enabled,
                "face_enrich_enabled": self.face_enrich_enabled,
                "face_photos_source_mode": self.face_photos_source_mode,
                "face_photos_ssh_host": self.face_photos_ssh_host,
                "face_photos_library_path": self.face_photos_library_path,
                "face_match_threshold": self.face_match_threshold,
                "face_match_margin": self.face_match_margin,
                "face_scan_scope_days": self.face_scan_scope_days,
                "photos_libraries": [dict(item) for item in self.photos_libraries],
                "photos_sync_enabled": self.photos_sync_enabled,
                "photos_sync_interval_s": self.photos_sync_interval_s,
                "photos_import_album": self.photos_import_album,
            }

    def effective_photos_libraries(self) -> list[dict[str, str]]:
        """Return configured photos_libraries, or a derived single entry from legacy face_photos_* settings."""
        with self._lock:
            if self.photos_libraries:
                return [dict(item) for item in self.photos_libraries]
            fallback_path = self.face_photos_library_path.strip()
            if fallback_path:
                mode = self.face_photos_source_mode
                ssh_host = self.face_photos_ssh_host.strip()
                return [
                    {
                        "id": photos_library_id(mode, ssh_host, fallback_path),
                        "label": _default_library_label(fallback_path),
                        "mode": mode,
                        "ssh_host": ssh_host,
                        "library_path": fallback_path,
                    }
                ]
            return []

    def to_public_dict(self) -> dict[str, Any]:
        """Return HTTP-safe settings dict with ai_api_key masked as ai_api_key_set."""
        with self._lock:
            data = self.to_dict()
            api_key = data.pop("ai_api_key", "")
            data["ai_api_key_set"] = bool(api_key)
            return data

    def update(
        self,
        *,
        bind_mode: str | None = None,
        port: int | None = None,
        open_browser_on_launch: bool | None = None,
        desktop_auto_sync: bool | None = None,
        backup_reminder_days: int | None = None,
        ai_provider: str | None = None,
        ai_base_url: str | None = None,
        ai_model: str | None = None,
        ai_allow_cloud: bool | None = None,
        ai_api_key: str | None = None,
        reminders_shortcut_name: str | None = None,
        enrich_auto_fast: bool | None = None,
        enrich_auto_deep: str | None = None,
        enrich_active_days: int | None = None,
        enrich_idle_seconds: int | None = None,
        enrich_coalesce_seconds: int | None = None,
        enrich_fast_vlm_enabled: bool | None = None,
        enrich_fast_vlm_lookback_days: int | None = None,
        enrich_fast_vlm_max_blobs: int | None = None,
        enrich_vlm_backfill_enabled: bool | None = None,
        face_enrich_enabled: bool | None = None,
        face_photos_source_mode: str | None = None,
        face_photos_ssh_host: str | None = None,
        face_photos_library_path: str | None = None,
        face_match_threshold: float | None = None,
        face_match_margin: float | None = None,
        face_scan_scope_days: int | None = None,
        photos_libraries: list[dict[str, str]] | None = None,
        photos_sync_enabled: bool | None = None,
        photos_sync_interval_s: int | None = None,
        photos_import_album: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            new_bind_mode = (
                _validate_bind_mode(bind_mode) if bind_mode is not None else self.bind_mode
            )
            new_port = _validate_port(port) if port is not None else self.port
            new_open = (
                _validate_bool("open_browser_on_launch", open_browser_on_launch)
                if open_browser_on_launch is not None
                else self.open_browser_on_launch
            )
            new_auto_sync = (
                _validate_bool("desktop_auto_sync", desktop_auto_sync)
                if desktop_auto_sync is not None
                else self.desktop_auto_sync
            )
            new_reminder_days = (
                _validate_reminder_days(backup_reminder_days)
                if backup_reminder_days is not None
                else self.backup_reminder_days
            )
            new_provider = (
                _validate_ai_provider(ai_provider) if ai_provider is not None else self.ai_provider
            )
            new_base_url = (
                _validate_ai_base_url(ai_base_url) if ai_base_url is not None else self.ai_base_url
            )
            if ai_model is not None:
                if not isinstance(ai_model, str):
                    raise ValueError(f"ai_model must be a string; got {type(ai_model).__name__}")
                new_model = ai_model.strip()
            else:
                new_model = self.ai_model
            new_allow_cloud = (
                _validate_bool("ai_allow_cloud", ai_allow_cloud)
                if ai_allow_cloud is not None
                else self.ai_allow_cloud
            )
            if ai_api_key is not None:
                if not isinstance(ai_api_key, str):
                    raise ValueError(f"ai_api_key must be a string; got {type(ai_api_key).__name__}")
                new_api_key = ai_api_key.strip()
            else:
                new_api_key = self.ai_api_key
            new_shortcut = (
                _validate_shortcut_name(reminders_shortcut_name)
                if reminders_shortcut_name is not None
                else self.reminders_shortcut_name
            )
            new_enrich_auto_fast = (
                _validate_bool("enrich_auto_fast", enrich_auto_fast)
                if enrich_auto_fast is not None
                else self.enrich_auto_fast
            )
            new_enrich_auto_deep = (
                _validate_enrich_auto_deep(enrich_auto_deep)
                if enrich_auto_deep is not None
                else self.enrich_auto_deep
            )
            new_enrich_active_days = (
                _clamp_int("enrich_active_days", enrich_active_days, 0, 3650)
                if enrich_active_days is not None
                else self.enrich_active_days
            )
            new_enrich_idle_seconds = (
                _clamp_int("enrich_idle_seconds", enrich_idle_seconds, 60, 3600)
                if enrich_idle_seconds is not None
                else self.enrich_idle_seconds
            )
            new_enrich_coalesce_seconds = (
                _clamp_int("enrich_coalesce_seconds", enrich_coalesce_seconds, 60, 7200)
                if enrich_coalesce_seconds is not None
                else self.enrich_coalesce_seconds
            )
            new_enrich_fast_vlm_enabled = (
                _validate_bool("enrich_fast_vlm_enabled", enrich_fast_vlm_enabled)
                if enrich_fast_vlm_enabled is not None
                else self.enrich_fast_vlm_enabled
            )
            new_enrich_fast_vlm_lookback_days = (
                _clamp_int("enrich_fast_vlm_lookback_days", enrich_fast_vlm_lookback_days, 1, 30)
                if enrich_fast_vlm_lookback_days is not None
                else self.enrich_fast_vlm_lookback_days
            )
            new_enrich_fast_vlm_max_blobs = (
                _clamp_int("enrich_fast_vlm_max_blobs", enrich_fast_vlm_max_blobs, 1, 50)
                if enrich_fast_vlm_max_blobs is not None
                else self.enrich_fast_vlm_max_blobs
            )
            new_enrich_vlm_backfill_enabled = (
                _validate_bool("enrich_vlm_backfill_enabled", enrich_vlm_backfill_enabled)
                if enrich_vlm_backfill_enabled is not None
                else self.enrich_vlm_backfill_enabled
            )
            new_face_enrich_enabled = (
                _validate_bool("face_enrich_enabled", face_enrich_enabled)
                if face_enrich_enabled is not None
                else self.face_enrich_enabled
            )
            new_face_source_mode = (
                _validate_face_source_mode(face_photos_source_mode)
                if face_photos_source_mode is not None
                else self.face_photos_source_mode
            )
            new_face_ssh_host = (
                _validate_face_ssh_host(face_photos_ssh_host)
                if face_photos_ssh_host is not None
                else self.face_photos_ssh_host
            )
            new_face_library_path = (
                _validate_face_library_path(face_photos_library_path)
                if face_photos_library_path is not None
                else self.face_photos_library_path
            )
            new_face_match_threshold = (
                _validate_float_range("face_match_threshold", face_match_threshold, 0.30, 0.70)
                if face_match_threshold is not None
                else self.face_match_threshold
            )
            new_face_match_margin = (
                _validate_float_range("face_match_margin", face_match_margin, 0.00, 0.25)
                if face_match_margin is not None
                else self.face_match_margin
            )
            new_face_scan_scope_days = (
                _validate_int_range("face_scan_scope_days", face_scan_scope_days, 0, 3650)
                if face_scan_scope_days is not None
                else self.face_scan_scope_days
            )
            new_photos_libraries = (
                _validate_photos_libraries(photos_libraries)
                if photos_libraries is not None
                else [dict(item) for item in self.photos_libraries]
            )
            new_photos_sync_enabled = (
                _validate_bool("photos_sync_enabled", photos_sync_enabled)
                if photos_sync_enabled is not None
                else self.photos_sync_enabled
            )
            new_photos_sync_interval_s = (
                _validate_int_range("photos_sync_interval_s", photos_sync_interval_s, 60, 86400)
                if photos_sync_interval_s is not None
                else self.photos_sync_interval_s
            )
            new_photos_import_album = (
                _validate_photos_import_album(photos_import_album)
                if photos_import_album is not None
                else self.photos_import_album
            )

            self.bind_mode = new_bind_mode
            self.port = new_port
            self.open_browser_on_launch = new_open
            self.desktop_auto_sync = new_auto_sync
            self.backup_reminder_days = new_reminder_days
            self.ai_provider = new_provider
            self.ai_base_url = new_base_url
            self.ai_model = new_model
            self.ai_allow_cloud = new_allow_cloud
            self.ai_api_key = new_api_key
            self.reminders_shortcut_name = new_shortcut
            self.enrich_auto_fast = new_enrich_auto_fast
            self.enrich_auto_deep = new_enrich_auto_deep
            self.enrich_active_days = new_enrich_active_days
            self.enrich_idle_seconds = new_enrich_idle_seconds
            self.enrich_coalesce_seconds = new_enrich_coalesce_seconds
            self.enrich_fast_vlm_enabled = new_enrich_fast_vlm_enabled
            self.enrich_fast_vlm_lookback_days = new_enrich_fast_vlm_lookback_days
            self.enrich_fast_vlm_max_blobs = new_enrich_fast_vlm_max_blobs
            self.enrich_vlm_backfill_enabled = new_enrich_vlm_backfill_enabled
            self.face_enrich_enabled = new_face_enrich_enabled
            self.face_photos_source_mode = new_face_source_mode
            self.face_photos_ssh_host = new_face_ssh_host
            self.face_photos_library_path = new_face_library_path
            self.face_match_threshold = new_face_match_threshold
            self.face_match_margin = new_face_match_margin
            self.face_scan_scope_days = new_face_scan_scope_days
            self.photos_libraries = new_photos_libraries
            self.photos_sync_enabled = new_photos_sync_enabled
            self.photos_sync_interval_s = new_photos_sync_interval_s
            self.photos_import_album = new_photos_import_album
            self._save()
            return self.to_dict()
