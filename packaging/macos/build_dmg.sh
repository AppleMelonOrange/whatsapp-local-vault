#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Build a self-contained WhatsApp Vault.app and compressed .dmg on macOS.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

ICON_SRC="$ROOT_DIR/wa_vault/web/apple-touch-icon.png"
ICNS_OUT="$SCRIPT_DIR/WhatsAppVault.icns"
VENV_DIR="$ROOT_DIR/.build-venv"
DIST_DIR="$ROOT_DIR/dist"
APP_PATH="$DIST_DIR/WhatsApp Vault.app"

TMP_WORK="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_WORK"
}
trap cleanup EXIT

if [[ ! -f "$ICON_SRC" ]]; then
  echo "Error: missing source icon at $ICON_SRC" >&2
  exit 1
fi

echo "==> Generating macOS app icon ($ICNS_OUT)"
ICONSET_DIR="$TMP_WORK/WhatsAppVault.iconset"
mkdir -p "$ICONSET_DIR"
sips -z 16 16     "$ICON_SRC" --out "$ICONSET_DIR/icon_16x16.png"      >/dev/null
sips -z 32 32     "$ICON_SRC" --out "$ICONSET_DIR/icon_16x16@2x.png"   >/dev/null
sips -z 32 32     "$ICON_SRC" --out "$ICONSET_DIR/icon_32x32.png"      >/dev/null
sips -z 64 64     "$ICON_SRC" --out "$ICONSET_DIR/icon_32x32@2x.png"   >/dev/null
sips -z 128 128   "$ICON_SRC" --out "$ICONSET_DIR/icon_128x128.png"    >/dev/null
sips -z 256 256   "$ICON_SRC" --out "$ICONSET_DIR/icon_128x128@2x.png" >/dev/null
sips -z 256 256   "$ICON_SRC" --out "$ICONSET_DIR/icon_256x256.png"    >/dev/null
sips -z 512 512   "$ICON_SRC" --out "$ICONSET_DIR/icon_256x256@2x.png" >/dev/null
sips -z 512 512   "$ICON_SRC" --out "$ICONSET_DIR/icon_512x512.png"    >/dev/null
sips -z 1024 1024 "$ICON_SRC" --out "$ICONSET_DIR/icon_512x512@2x.png" >/dev/null
iconutil -c icns "$ICONSET_DIR" -o "$ICNS_OUT"

echo "==> Preparing build virtualenv ($VENV_DIR)"
if [[ ! -d "$VENV_DIR" ]]; then
  python3 -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/python" -m pip install --upgrade pip >/dev/null
"$VENV_DIR/bin/python" -m pip install -e "$ROOT_DIR[build]" >/dev/null

echo "==> Building WhatsApp Vault.app via PyInstaller"
"$VENV_DIR/bin/pyinstaller" --noconfirm --clean \
  --distpath "$DIST_DIR" \
  --workpath "$ROOT_DIR/build/pyinstaller" \
  "$SCRIPT_DIR/WhatsAppVault.spec"

if [[ ! -d "$APP_PATH" ]]; then
  echo "Error: expected app bundle not found at $APP_PATH" >&2
  exit 1
fi

SIGN_ID="${CODESIGN_IDENTITY:--}"
echo "==> Signing app bundle (identity: $SIGN_ID)"
codesign --force --deep --sign "$SIGN_ID" "$APP_PATH"

VERSION="$("$VENV_DIR/bin/python" -c "import tomllib, pathlib; print(tomllib.loads(pathlib.Path('$ROOT_DIR/pyproject.toml').read_text('utf-8'))['project']['version'])")"
ARCH="$(uname -m)"
DMG_PATH="$DIST_DIR/WhatsApp-Vault-${VERSION}-macos-${ARCH}.dmg"

echo "==> Creating compressed DMG ($DMG_PATH)"
STAGE_DIR="$TMP_WORK/dmg_stage"
mkdir -p "$STAGE_DIR"
cp -R "$APP_PATH" "$STAGE_DIR/"
ln -s /Applications "$STAGE_DIR/Applications"

rm -f "$DMG_PATH"
hdiutil create \
  -volname "WhatsApp Vault" \
  -srcfolder "$STAGE_DIR" \
  -ov \
  -format UDZO \
  "$DMG_PATH" >/dev/null

echo "Built: $DMG_PATH"
