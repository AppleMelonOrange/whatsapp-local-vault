#!/bin/sh
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
# Strictly read-only Apple Photos library indexer (built-in macOS tools only).

SQLITE="/usr/bin/sqlite3"
STAT="/usr/bin/stat"
SHASUM="/usr/bin/shasum"
AWK="/usr/bin/awk"
MKTEMP="/usr/bin/mktemp"
TR="/usr/bin/tr"

usage() {
  printf 'Usage: %s {test|stat|list|hash} <library_path>\n' "$0" >&2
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

if [ "$MODE" = "hash" ]; then
  if [ -z "$LIB_PATH" ] || [ ! -e "$LIB_PATH" ]; then
    printf 'missing_path: Photos library path does not exist.\n' >&2
    exit 1
  fi
  if [ ! -r "$LIB_PATH" ] || [ ! -x "$LIB_PATH" ]; then
    printf 'permission_denied: Permission denied accessing Photos library folder.\n' >&2
    exit 1
  fi

  TAB=$(printf '\t')
  while IFS="$TAB" read -r h_uuid h_rel || [ -n "$h_uuid" ]; do
    [ -n "$h_uuid" ] || continue
    # Validate rel_orig_path: non-empty, no leading '/', no '..' segment, no backslash or control chars.
    valid_rel=1
    case "$h_rel" in
      ''|/*|*\\*)
        valid_rel=0
        ;;
    esac
    case "/$h_rel/" in
      */../*|*/./*|*//*)
        valid_rel=0
        ;;
    esac
    if [ "$valid_rel" -eq 1 ]; then
      has_ctrl=$(printf '%s' "$h_rel" | "$AWK" '{for (i=1; i<=length($0); i++) { c = substr($0, i, 1); if (c < " " || c == "\177") { print 1; exit } }}')
      if [ "$has_ctrl" = "1" ]; then
        valid_rel=0
      fi
    fi

    if [ "$valid_rel" -ne 1 ]; then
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

usage
