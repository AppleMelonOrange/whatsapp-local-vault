#!/bin/sh
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
# Strictly read-only Apple Photos library indexer (built-in macOS tools only).

SQLITE="/usr/bin/sqlite3"
STAT="/usr/bin/stat"
SHASUM="/usr/bin/shasum"
SIPS="/usr/bin/sips"
BASE64="/usr/bin/base64"
AWK="/usr/bin/awk"
MKTEMP="/usr/bin/mktemp"
TR="/usr/bin/tr"
OSASCRIPT="/usr/bin/osascript"

usage() {
  printf 'Usage: %s {test|stat|list|hash|people|thumbs|preview-thumb|open-asset} <library_path> [args...]\n' "$0" >&2
  exit 2
}

[ "$#" -ge 2 ] || usage
MODE="$1"
LIB_PATH="$2"

TMP_DIR=$("$MKTEMP" -d /tmp/wa_photos_idx.XXXXXX) || exit 1
/bin/chmod 700 "$TMP_DIR"
trap '/bin/rm -rf "$TMP_DIR"' EXIT INT TERM HUP

run_sqlite() {
  "$SQLITE" -readonly -init /dev/null -list -noheader -batch "$@"
}

encode_file_uri() {
  printf '%s' "$1" | "$AWK" '{
    gsub(/%/, "%25");
    gsub(/\?/, "%3F");
    gsub(/#/, "%23");
    printf "file:%s?mode=ro", $0;
  }'
}

OPEN_ERR_CODE=""
OPEN_ERR_MSG=""
RO_URI=""
ASSET_TABLE=""

check_library_db_paths() {
  if [ -z "$LIB_PATH" ] || [ ! -e "$LIB_PATH" ]; then
    OPEN_ERR_CODE="missing_path"
    OPEN_ERR_MSG="Photos library path does not exist."
    return 1
  fi
  if [ ! -r "$LIB_PATH" ] || [ ! -x "$LIB_PATH" ]; then
    OPEN_ERR_CODE="permission_denied"
    OPEN_ERR_MSG="Permission denied accessing Photos library folder."
    return 1
  fi

  db_dir="$LIB_PATH/database"
  db_path="$db_dir/Photos.sqlite"
  if [ -e "$db_dir" ] && { [ ! -r "$db_dir" ] || [ ! -x "$db_dir" ]; }; then
    OPEN_ERR_CODE="permission_denied"
    OPEN_ERR_MSG="Permission denied accessing Photos database folder."
    return 1
  fi
  if [ ! -e "$db_path" ]; then
    OPEN_ERR_CODE="missing_path"
    OPEN_ERR_MSG="Photos.sqlite not found inside library database directory."
    return 1
  fi
  if [ ! -r "$db_path" ]; then
    OPEN_ERR_CODE="permission_denied"
    OPEN_ERR_MSG="Permission denied reading Photos.sqlite."
    return 1
  fi
  return 0
}

detect_asset_table() {
  uri="$1"
  has_zasset=$(run_sqlite "$uri" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ZASSET';" 2>/dev/null || printf '0')
  case "$has_zasset" in
    ''|*[!0-9]*) has_zasset=0 ;;
  esac
  if [ "$has_zasset" -gt 0 ]; then
    ASSET_TABLE="ZASSET"
    return 0
  fi
  has_zgen=$(run_sqlite "$uri" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ZGENERICASSET';" 2>/dev/null || printf '0')
  case "$has_zgen" in
    ''|*[!0-9]*) has_zgen=0 ;;
  esac
  if [ "$has_zgen" -gt 0 ]; then
    ASSET_TABLE="ZGENERICASSET"
    return 0
  fi
  return 1
}

open_ro_photos_db() {
  check_library_db_paths || return 1

  db_path="$LIB_PATH/database/Photos.sqlite"
  candidate_uri=$(encode_file_uri "$db_path")
  err_file="$TMP_DIR/sqlite.err"

  if run_sqlite "$candidate_uri" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('ZASSET','ZGENERICASSET');" >/dev/null 2>"$err_file"; then
    if detect_asset_table "$candidate_uri" && run_sqlite "$candidate_uri" "SELECT COUNT(*) FROM $ASSET_TABLE WHERE ZKIND IN (0, 1);" >/dev/null 2>"$err_file"; then
      RO_URI="$candidate_uri"
      return 0
    fi
  fi

  err_txt=$("$TR" '\n' ' ' < "$err_file" 2>/dev/null || true)
  low_err=$(printf '%s' "$err_txt" | "$AWK" '{print tolower($0)}')
  case "$low_err" in
    *"authorization denied"*|*"permission denied"*|*"operation not permitted"*)
      OPEN_ERR_CODE="permission_denied"
      OPEN_ERR_MSG="$err_txt"
      return 1
      ;;
  esac

  # Fallback: strictly read-only online backup into private 0700 temp directory.
  backup_db="$TMP_DIR/Photos.sqlite"
  if run_sqlite "$candidate_uri" ".backup '$backup_db'" >/dev/null 2>"$err_file"; then
    backup_uri=$(encode_file_uri "$backup_db")
    if detect_asset_table "$backup_uri" && run_sqlite "$backup_uri" "SELECT COUNT(*) FROM $ASSET_TABLE WHERE ZKIND IN (0, 1);" >/dev/null 2>"$err_file"; then
      RO_URI="$backup_uri"
      return 0
    fi
  fi

  err_txt=$("$TR" '\n' ' ' < "$err_file" 2>/dev/null || true)
  low_err=$(printf '%s' "$err_txt" | "$AWK" '{print tolower($0)}')
  case "$low_err" in
    *"authorization denied"*|*"permission denied"*|*"operation not permitted"*)
      OPEN_ERR_CODE="permission_denied"
      OPEN_ERR_MSG="$err_txt"
      ;;
    *)
      OPEN_ERR_CODE="sqlite_error"
      OPEN_ERR_MSG="${err_txt:-Failed to query Photos.sqlite}"
      ;;
  esac
  return 1
}

stat_db_files() {
  db_path="$LIB_PATH/database/Photos.sqlite"
  wal_path="${db_path}-wal"
  db_stat=$("$STAT" -f '%m	%z' "$db_path" 2>/dev/null || printf '0\t0')
  if [ -e "$wal_path" ]; then
    wal_stat=$("$STAT" -f '%m	%z' "$wal_path" 2>/dev/null || printf '0\t0')
  else
    wal_stat=$(printf '0\t0')
  fi
  printf '%s\t%s\n' "$db_stat" "$wal_stat"
}

if [ "$MODE" = "stat" ]; then
  if ! check_library_db_paths; then
    printf '%s: %s\n' "$OPEN_ERR_CODE" "$OPEN_ERR_MSG" >&2
    exit 1
  fi
  st=$(stat_db_files)
  printf 'STAT\t%s\n' "$st"
  exit 0
fi

if [ "$MODE" = "test" ]; then
  if ! open_ro_photos_db; then
    printf '%s: %s\n' "$OPEN_ERR_CODE" "$OPEN_ERR_MSG" >&2
    exit 1
  fi
  cnt=$(run_sqlite "$RO_URI" "SELECT COUNT(*) FROM $ASSET_TABLE WHERE ZKIND IN (0, 1);" 2>/dev/null || printf '0')
  case "$cnt" in
    ''|*[!0-9]*) cnt=0 ;;
  esac
  db_path="$LIB_PATH/database/Photos.sqlite"
  db_stat=$("$STAT" -f '%m	%z' "$db_path" 2>/dev/null || printf '0\t0')
  printf 'OK\t%s\t%s\n' "$cnt" "$db_stat"
  exit 0
fi

if [ "$MODE" = "list" ]; then
  if ! open_ro_photos_db; then
    printf '%s: %s\n' "$OPEN_ERR_CODE" "$OPEN_ERR_MSG" >&2
    exit 1
  fi

  has_attr=$(run_sqlite "$RO_URI" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ZADDITIONALASSETATTRIBUTES';" 2>/dev/null || printf '0')
  case "$has_attr" in
    ''|*[!0-9]*) has_attr=0 ;;
  esac

  join_sql=""
  orig_size_expr="0"
  if [ "$has_attr" -gt 0 ]; then
    attr_cols=$(run_sqlite -separator '|' "$RO_URI" "PRAGMA table_info(ZADDITIONALASSETATTRIBUTES);" 2>/dev/null || true)
    has_attr_zasset=$(printf '%s\n' "$attr_cols" | "$AWK" -F'|' '$2 == "ZASSET" {f=1} END {print f+0}')
    has_attr_origsize=$(printf '%s\n' "$attr_cols" | "$AWK" -F'|' '$2 == "ZORIGINALFILESIZE" {f=1} END {print f+0}')
    if [ "$has_attr_zasset" -gt 0 ]; then
      join_sql="LEFT JOIN ZADDITIONALASSETATTRIBUTES attr ON attr.ZASSET = a.Z_PK"
    else
      asset_cols=$(run_sqlite -separator '|' "$RO_URI" "PRAGMA table_info($ASSET_TABLE);" 2>/dev/null || true)
      has_asset_attr=$(printf '%s\n' "$asset_cols" | "$AWK" -F'|' '$2 == "ZADDITIONALATTRIBUTES" {f=1} END {print f+0}')
      if [ "$has_asset_attr" -gt 0 ]; then
        join_sql="LEFT JOIN ZADDITIONALASSETATTRIBUTES attr ON attr.Z_PK = a.ZADDITIONALATTRIBUTES"
      fi
    fi
    if [ -n "$join_sql" ] && [ "$has_attr_origsize" -gt 0 ]; then
      orig_size_expr="COALESCE(attr.ZORIGINALFILESIZE, 0)"
    fi
  fi

  TAB=$(printf '\t')
  REL_PATH_RAW="CASE WHEN COALESCE(TRIM(a.ZFILENAME), '') = '' THEN '' ELSE ltrim(CASE WHEN COALESCE(TRIM(a.ZDIRECTORY), '') = '' THEN TRIM(a.ZFILENAME) ELSE trim(a.ZDIRECTORY, '/') || '/' || ltrim(TRIM(a.ZFILENAME), '/') END, '/') END"
  REL_PATH_CLEAN="replace(replace(replace($REL_PATH_RAW, char(9), ''), char(10), ''), char(13), '')"
  UUID_CLEAN="replace(replace(replace(TRIM(a.ZUUID), char(9), ''), char(10), ''), char(13), '')"

  run_sqlite -separator "$TAB" "$RO_URI" "
    SELECT
      'ASSET',
      $UUID_CLEAN,
      COALESCE(a.ZKIND, 0),
      $orig_size_expr,
      COALESCE(a.ZWIDTH, 0),
      COALESCE(a.ZHEIGHT, 0),
      COALESCE(a.ZDURATION, 0),
      COALESCE(a.ZDATECREATED, ''),
      COALESCE(a.ZMODIFICATIONDATE, ''),
      COALESCE(a.ZTRASHEDSTATE, 0),
      COALESCE(a.ZHIDDEN, 0),
      $REL_PATH_CLEAN
    FROM $ASSET_TABLE a
    $join_sql
    WHERE a.ZKIND IN (0, 1)
      AND a.ZUUID IS NOT NULL
      AND TRIM(a.ZUUID) != '';
  "
  exit 0
fi

if [ "$MODE" = "hash" ] || [ "$MODE" = "thumbs" ] || [ "$MODE" = "preview-thumb" ]; then
  if [ -z "$LIB_PATH" ] || [ ! -e "$LIB_PATH" ]; then
    printf 'missing_path: Photos library path does not exist.\n' >&2
    exit 1
  fi
  if [ ! -r "$LIB_PATH" ] || [ ! -x "$LIB_PATH" ]; then
    printf 'permission_denied: Permission denied accessing Photos library folder.\n' >&2
    exit 1
  fi
fi

is_safe_token() {
  tok="$1"
  case "$tok" in
    ''|*/*|*\\*|*..*)
      return 1
      ;;
  esac
  has_ctrl=$(printf '%s' "$tok" | "$AWK" '{for (i=1; i<=length($0); i++) { c = substr($0, i, 1); if (c < " " || c == "\177") { print 1; exit } }}')
  [ "$has_ctrl" = "1" ] && return 1
  return 0
}

is_safe_rel_path() {
  rel="$1"
  allow_empty="${2:-0}"
  if [ -z "$rel" ]; then
    [ "$allow_empty" -eq 1 ] && return 0
    return 1
  fi
  case "$rel" in
    /*|*\\*)
      return 1
      ;;
  esac
  case "/$rel/" in
    */../*|*/./*|*//*)
      return 1
      ;;
  esac
  has_ctrl=$(printf '%s' "$rel" | "$AWK" '{for (i=1; i<=length($0); i++) { c = substr($0, i, 1); if (c < " " || c == "\177") { print 1; exit } }}')
  [ "$has_ctrl" = "1" ] && return 1
  return 0
}

resolve_thumb_source() {
  r_uuid="$1"
  r_rel="$2"
  r_kind="${3:-0}"

  first_char=$(printf '%s' "$r_uuid" | "$AWK" '{print toupper(substr($0, 1, 1))}')
  rel_dir=""
  case "$r_rel" in
    */*) rel_dir="${r_rel%/*}" ;;
  esac

  for sub in "$first_char" "$rel_dir"; do
    [ -n "$sub" ] || continue
    for deriv_dir in "$LIB_PATH/resources/derivatives/$sub" "$LIB_PATH/resources/derivatives/masters/$sub"; do
      if [ -d "$deriv_dir" ]; then
        for cand in \
          "$deriv_dir/${r_uuid}_1_105_c.jpeg" "$deriv_dir/${r_uuid}_1_105_c"* \
          "$deriv_dir/${r_uuid}_1_102_o.jpeg" "$deriv_dir/${r_uuid}_1_102_o"* \
          "$deriv_dir/${r_uuid}_4_5005_c.jpeg" "$deriv_dir/${r_uuid}_4_5005_c"* \
          "$deriv_dir/${r_uuid}_1_201_a"*; do
          if [ -f "$cand" ] && [ -r "$cand" ]; then
            printf '%s' "$cand"
            return 0
          fi
        done
      fi
    done
  done

  if [ -n "$r_rel" ]; then
    deriv_rel="$LIB_PATH/resources/derivatives/$r_rel"
    if [ -f "$deriv_rel" ] && [ -r "$deriv_rel" ]; then
      printf '%s' "$deriv_rel"
      return 0
    fi
  fi

  # Never fall back to full video originals when no derivative exists.
  if [ "$r_kind" = "0" ] && [ -n "$r_rel" ]; then
    if [ -f "$LIB_PATH/originals/$r_rel" ] && [ -r "$LIB_PATH/originals/$r_rel" ]; then
      printf '%s' "$LIB_PATH/originals/$r_rel"
      return 0
    fi
    if [ -f "$LIB_PATH/Masters/$r_rel" ] && [ -r "$LIB_PATH/Masters/$r_rel" ]; then
      printf '%s' "$LIB_PATH/Masters/$r_rel"
      return 0
    fi
  fi
  return 1
}

if [ "$MODE" = "people" ]; then
  if ! open_ro_photos_db; then
    printf '%s: %s\n' "$OPEN_ERR_CODE" "$OPEN_ERR_MSG" >&2
    exit 1
  fi
  has_df=$(run_sqlite "$RO_URI" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ZDETECTEDFACE';" 2>/dev/null || printf '0')
  has_zp=$(run_sqlite "$RO_URI" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ZPERSON';" 2>/dev/null || printf '0')
  case "$has_df" in ''|*[!0-9]*) has_df=0 ;; esac
  case "$has_zp" in ''|*[!0-9]*) has_zp=0 ;; esac
  if [ "$has_df" -eq 0 ] || [ "$has_zp" -eq 0 ]; then
    exit 0
  fi

  df_cols=$(run_sqlite -separator '|' "$RO_URI" "PRAGMA table_info(ZDETECTEDFACE);" 2>/dev/null || true)
  zp_cols=$(run_sqlite -separator '|' "$RO_URI" "PRAGMA table_info(ZPERSON);" 2>/dev/null || true)
  has_df_person=$(printf '%s\n' "$df_cols" | "$AWK" -F'|' '$2 == "ZPERSONFORFACE" {f=1} END {print f+0}')
  has_df_asset=$(printf '%s\n' "$df_cols" | "$AWK" -F'|' '$2 == "ZASSETFORFACE" {f=1} END {print f+0}')
  has_zp_uuid=$(printf '%s\n' "$zp_cols" | "$AWK" -F'|' '$2 == "ZPERSONUUID" {f=1} END {print f+0}')
  has_zp_merge=$(printf '%s\n' "$zp_cols" | "$AWK" -F'|' '$2 == "ZMERGETARGETPERSON" {f=1} END {print f+0}')
  if [ "$has_df_person" -eq 0 ] || [ "$has_df_asset" -eq 0 ] || [ "$has_zp_uuid" -eq 0 ]; then
    exit 0
  fi

  merge_join=""
  person_uuid_raw="TRIM(p.ZPERSONUUID)"
  if [ "$has_zp_merge" -gt 0 ]; then
    merge_join="LEFT JOIN ZPERSON mp ON mp.Z_PK = p.ZMERGETARGETPERSON"
    person_uuid_raw="COALESCE(NULLIF(TRIM(mp.ZPERSONUUID), ''), TRIM(p.ZPERSONUUID))"
  fi

  TAB=$(printf '\t')
  ASSET_UUID_CLEAN="replace(replace(replace(TRIM(a.ZUUID), char(9), ''), char(10), ''), char(13), '')"
  PERSON_UUID_CLEAN="replace(replace(replace($person_uuid_raw, char(9), ''), char(10), ''), char(13), '')"

  run_sqlite -separator "$TAB" "$RO_URI" "
    SELECT DISTINCT
      'ASSET_PERSON',
      $ASSET_UUID_CLEAN,
      $PERSON_UUID_CLEAN
    FROM ZDETECTEDFACE f
    JOIN ZPERSON p ON p.Z_PK = f.ZPERSONFORFACE
    $merge_join
    JOIN $ASSET_TABLE a ON a.Z_PK = f.ZASSETFORFACE
    WHERE a.ZKIND IN (0, 1)
      AND COALESCE(a.ZTRASHEDSTATE, 0) = 0
      AND COALESCE(a.ZHIDDEN, 0) = 0
      AND a.ZUUID IS NOT NULL
      AND TRIM(a.ZUUID) != ''
      AND $person_uuid_raw IS NOT NULL
      AND $person_uuid_raw != '';
  "
  exit 0
fi

if [ "$MODE" = "thumbs" ]; then
  if [ ! -x "$SIPS" ]; then
    printf 'sips_missing: /usr/bin/sips is required\n' >&2
    exit 1
  fi
  TAB=$(printf '\t')
  out_bmp="$TMP_DIR/t.bmp"
  while IFS="$TAB" read -r t_uuid t_rel t_kind || [ -n "$t_uuid" ]; do
    [ -n "$t_uuid" ] || continue
    if ! is_safe_token "$t_uuid" || ! is_safe_rel_path "$t_rel" 1; then
      printf 'MISS\t%s\n' "$t_uuid"
      continue
    fi
    case "$t_kind" in
      1) eff_kind=1 ;;
      *) eff_kind=0 ;;
    esac
    src=$(resolve_thumb_source "$t_uuid" "$t_rel" "$eff_kind" || true)
    if [ -z "$src" ]; then
      printf 'MISS\t%s\n' "$t_uuid"
      continue
    fi
    /bin/rm -f "$out_bmp"
    if "$SIPS" -z 16 16 -s format bmp "$src" --out "$out_bmp" >/dev/null 2>&1 && [ -s "$out_bmp" ]; then
      b64=$("$BASE64" < "$out_bmp" | "$TR" -d '\r\n')
      if [ -n "$b64" ]; then
        printf 'THUMB\t%s\t%s\n' "$t_uuid" "$b64"
      else
        printf 'MISS\t%s\n' "$t_uuid"
      fi
    else
      printf 'MISS\t%s\n' "$t_uuid"
    fi
  done
  exit 0
fi

if [ "$MODE" = "preview-thumb" ]; then
  [ "$#" -ge 3 ] || usage
  if [ ! -x "$SIPS" ]; then
    printf 'sips_missing: /usr/bin/sips is required\n' >&2
    exit 1
  fi
  P_UUID="$3"
  P_REL="${4:-}"
  if ! is_safe_token "$P_UUID" || ! is_safe_rel_path "$P_REL" 1; then
    printf 'invalid_path: Invalid asset identifier or path.\n' >&2
    exit 1
  fi
  # For preview-thumb, avoid sending raw video files to sips if no derivative exists.
  p_kind=0
  low_rel=$(printf '%s' "$P_REL" | "$AWK" '{print tolower($0)}')
  case "$low_rel" in
    *.mp4|*.mov|*.m4v|*.webm|*.3gp|*.mkv|*.avi)
      p_kind=1
      ;;
  esac
  src=$(resolve_thumb_source "$P_UUID" "$P_REL" "$p_kind" || true)
  if [ -z "$src" ]; then
    printf 'not_found: Preview thumbnail source not found.\n' >&2
    exit 1
  fi
  out_jpg="$TMP_DIR/p.jpg"
  /bin/rm -f "$out_jpg"
  if ! "$SIPS" -Z 480 -s format jpeg -s formatOptions 75 "$src" --out "$out_jpg" >/dev/null 2>&1 || [ ! -s "$out_jpg" ]; then
    printf 'not_found: Failed to render preview thumbnail.\n' >&2
    exit 1
  fi
  b64=$("$BASE64" < "$out_jpg" | "$TR" -d '\r\n')
  if [ -z "$b64" ]; then
    printf 'not_found: Empty preview thumbnail output.\n' >&2
    exit 1
  fi
  printf 'PREVIEW\t%s\n' "$b64"
  exit 0
fi

if [ "$MODE" = "hash" ]; then
  TAB=$(printf '\t')
  while IFS="$TAB" read -r h_uuid h_rel || [ -n "$h_uuid" ]; do
    [ -n "$h_uuid" ] || continue
    if ! is_safe_rel_path "$h_rel" 0; then
      printf 'MISS\t%s\n' "$h_uuid"
      continue
    fi

    target=""
    if [ -f "$LIB_PATH/originals/$h_rel" ] && [ -r "$LIB_PATH/originals/$h_rel" ]; then
      target="$LIB_PATH/originals/$h_rel"
    elif [ -f "$LIB_PATH/Masters/$h_rel" ] && [ -r "$LIB_PATH/Masters/$h_rel" ]; then
      target="$LIB_PATH/Masters/$h_rel"
    fi

    if [ -z "$target" ]; then
      printf 'MISS\t%s\n' "$h_uuid"
      continue
    fi

    digest=$("$SHASUM" -a 256 -- "$target" 2>/dev/null | "$AWK" '{print tolower($1)}')
    if [ -n "$digest" ]; then
      printf 'HASH\t%s\t%s\n' "$h_uuid" "$digest"
    else
      printf 'MISS\t%s\n' "$h_uuid"
    fi
  done
  exit 0
fi

if [ "$MODE" = "open-asset" ]; then
  [ "$#" -ge 3 ] || usage
  O_UUID="$3"
  # Enforce ^[A-Fa-f0-9-]{8,64}$ before passing to osascript argv or JSON output.
  if [ "${#O_UUID}" -lt 8 ] || [ "${#O_UUID}" -gt 64 ]; then
    printf 'invalid_uuid: Invalid asset UUID.\n' >&2
    exit 2
  fi
  case "$O_UUID" in
    *[!A-Fa-f0-9-]*)
      printf 'invalid_uuid: Invalid asset UUID.\n' >&2
      exit 2
      ;;
  esac
  if [ ! -x "$OSASCRIPT" ]; then
    printf 'osascript_missing: /usr/bin/osascript is required\n' >&2
    exit 1
  fi
  err_file="$TMP_DIR/osascript.err"
  if ! "$OSASCRIPT" - "$O_UUID" <<'APPLESCRIPT' >/dev/null 2>"$err_file"; then
on run argv
  set u to item 1 of argv
  tell application "Photos"
    activate
    try
      set targetItem to media item id (u & "/L0/001")
    on error
      set targetItem to media item id u
    end try
    try
      spotlight targetItem
    on error
      set selection to {targetItem}
    end try
  end tell
end run
APPLESCRIPT
    err_txt=$("$TR" '\r\n' '  ' < "$err_file" 2>/dev/null || true)
    printf 'photos_open_failed: %s\n' "${err_txt:-Failed to open asset in Photos.}" >&2
    exit 1
  fi
  printf '{"ok": true, "asset_uuid": "%s"}\n' "$O_UUID"
  exit 0
fi

usage
