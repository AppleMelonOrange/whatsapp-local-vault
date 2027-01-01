# -*- mode: python ; coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
"""PyInstaller spec for building the single-package macOS WhatsApp Vault.app."""

from __future__ import annotations

import os
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

SPEC_DIR = Path(SPECPATH).resolve()
ROOT_DIR = SPEC_DIR.parent.parent

VERSION = "0.1.8"
pyproject_path = ROOT_DIR / "pyproject.toml"
if tomllib is not None and pyproject_path.is_file():
    try:
        VERSION = str(tomllib.loads(pyproject_path.read_text("utf-8"))["project"]["version"])
    except Exception:
        pass

datas = [
    (str(ROOT_DIR / "wa_vault" / "web"), "wa_vault/web"),
    (str(ROOT_DIR / "wa_vault" / "adapters"), "wa_vault/adapters"),
]

binaries = []
ffmpeg_src = os.environ.get("WA_VAULT_BUNDLE_FFMPEG", "").strip()
if ffmpeg_src and Path(ffmpeg_src).expanduser().is_file():
    binaries.append((str(Path(ffmpeg_src).expanduser()), "bin"))

icns_path = SPEC_DIR / "WhatsAppVault.icns"
icon_arg = str(icns_path) if icns_path.is_file() else None

a = Analysis(
    [str(ROOT_DIR / "wa_vault" / "app_entry.py")],
    pathex=[str(ROOT_DIR)],
    binaries=binaries,
    datas=datas,
    hiddenimports=[
        "AppKit",
        "Foundation",
        "objc",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="WhatsApp Vault",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="WhatsApp Vault",
)

app = BUNDLE(
    coll,
    name="WhatsApp Vault.app",
    icon=icon_arg,
    bundle_identifier="com.whatsappvault.app",
    info_plist={
        "CFBundleName": "WhatsApp Vault",
        "CFBundleDisplayName": "WhatsApp Vault",
        "CFBundleIdentifier": "com.whatsappvault.app",
        "CFBundleShortVersionString": VERSION,
        "CFBundleVersion": VERSION,
        "LSUIElement": True,
        "NSHighResolutionCapable": True,
        "NSAppleEventsUsageDescription": "WhatsApp Vault uses Apple Events to import media you select into Apple Photos.",
    },
)
