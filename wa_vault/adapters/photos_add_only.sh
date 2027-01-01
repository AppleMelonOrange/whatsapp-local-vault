#!/bin/sh
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
# Strictly add-only Apple Photos importer (check-active + album creation + import only).

PATH="/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

usage() {
  printf 'Usage: %s {check-active <lib_path> | import <lib_path> <album_name> <file1> [file2 ...]}\n' "$0" >&2
  exit 2
}

check_active_lib() {
  lib_arg="$1"
  if [ -z "$lib_arg" ]; then
    printf 'DIFFERENT_LIBRARY_OPEN\n'
    return 0
  fi
  canon=$(cd "$lib_arg" 2>/dev/null && pwd -P || printf '%s' "$lib_arg")
  canon=${canon%/}
  pid=$(pgrep -x Photos | head -n 1 || true)
  if [ -z "$pid" ]; then
    printf 'PHOTOS_NOT_RUNNING\n'
    return 0
  fi
  if lsof -Fn -p "$pid" 2>/dev/null | grep -Fq "n${canon}/database/Photos.sqlite"; then
    printf 'ACTIVE_OK\n'
  else
    printf 'DIFFERENT_LIBRARY_OPEN\n'
  fi
  return 0
}

[ "$#" -ge 2 ] || usage
CMD="$1"
LIB="$2"

if [ "$CMD" = "check-active" ]; then
  check_active_lib "$LIB"
  exit 0
fi

if [ "$CMD" = "import" ]; then
  [ "$#" -ge 4 ] || usage
  ALBUM="$3"
  shift 3

  ACTIVE_STATUS=$(check_active_lib "$LIB")
  if [ "$ACTIVE_STATUS" = "PHOTOS_NOT_RUNNING" ]; then
    printf 'PHOTOS_NOT_RUNNING\n' >&2
    exit 42
  fi
  if [ "$ACTIVE_STATUS" != "ACTIVE_OK" ]; then
    printf 'DIFFERENT_LIBRARY_OPEN\n' >&2
    exit 43
  fi

  TMP_OUT=$(/usr/bin/mktemp /tmp/wa_photos_imp.XXXXXX) || exit 1
  trap '/bin/rm -f "$TMP_OUT"' EXIT INT TERM HUP

  /usr/bin/osascript - "$ALBUM" "$@" <<'APPLESCRIPT' >"$TMP_OUT" || exit $?
on run argv
  set albumName to item 1 of argv
  set fileList to {}
  repeat with i from 2 to count of argv
    set end of fileList to (POSIX file (item i of argv))
  end repeat
  tell application "Photos"
    if albumName is not "" then
      if not (exists album albumName) then
        make new album named albumName
      end if
      set targetAlbum to album albumName
      set importedItems to import fileList into targetAlbum skip check duplicates true
    else
      set importedItems to import fileList skip check duplicates true
    end if
    set outIds to {}
    repeat with itm in importedItems
      set end of outIds to (id of itm as text)
    end repeat
  end tell
  set AppleScript's text item delimiters to linefeed
  return outIds as text
end run
APPLESCRIPT

  /usr/bin/tr '\r' '\n' <"$TMP_OUT" | while IFS= read -r item_id; do
    [ -n "$item_id" ] && printf 'IMPORTED\t%s\n' "$item_id"
  done
  exit 0
fi

usage
