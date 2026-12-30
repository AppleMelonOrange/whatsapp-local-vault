#!/bin/sh
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
# Read-only Apple Photos face seed extractor (built-in macOS tools only).

SQLITE="/usr/bin/sqlite3"
SIPS="/usr/bin/sips"
BASE64="/usr/bin/base64"
AWK="/usr/bin/awk"
MKTEMP="/usr/bin/mktemp"
XXD="/usr/bin/xxd"
STAT="/usr/bin/stat"
TR="/usr/bin/tr"

usage() {
  printf 'Usage: %s {test|extract} <library_path> [max_per_person]\n' "$0" >&2
  exit 2
}

[ "$#" -ge 2 ] || usage
MODE="$1"
LIB_PATH="$2"
MAX_PER_PERSON="${3:-20}"

case "$MAX_PER_PERSON" in
  ''|*[!0-9]*)
    MAX_PER_PERSON=20
    ;;
  *)
    if [ "$MAX_PER_PERSON" -lt 1 ]; then
      MAX_PER_PERSON=20
    fi
    ;;
esac

TMP_DIR=$("$MKTEMP" -d /tmp/wa_photos_seed.XXXXXX) || exit 1
/bin/chmod 700 "$TMP_DIR"
trap '/bin/rm -rf "$TMP_DIR"' EXIT INT TERM HUP

HAS_SIPS_JSON="false"
if [ -x "$SIPS" ]; then
  HAS_SIPS_JSON="true"
fi

run_sqlite() {
  "$SQLITE" -init /dev/null -list -noheader -batch "$@"
}

emit_test_result() {
  t_ok="$1"
  t_reach="$2"
  t_read="$3"
  t_count="$4"
  t_code="$5"
  t_hint="$6"
  if [ -z "$t_code" ]; then
    run_sqlite :memory: "SELECT json_object('ok', json('$t_ok'), 'reachable', json('$t_reach'), 'readable', json('$t_read'), 'named_people_count', CAST($t_count AS INTEGER), 'has_sips', json('$HAS_SIPS_JSON'), 'error_code', NULL, 'error_hint', '');"
  else
    t_code_esc=$(printf '%s' "$t_code" | "$AWK" '{gsub(/\x27/,"\x27\x27"); print}')
    t_hint_esc=$(printf '%s' "$t_hint" | "$AWK" '{gsub(/\x27/,"\x27\x27"); print}')
    run_sqlite :memory: "SELECT json_object('ok', json('$t_ok'), 'reachable', json('$t_reach'), 'readable', json('$t_read'), 'named_people_count', CAST($t_count AS INTEGER), 'has_sips', json('$HAS_SIPS_JSON'), 'error_code', '$t_code_esc', 'error_hint', '$t_hint_esc');"
  fi
}

encode_file_uri() {
  printf '%s' "$1" | "$AWK" '{
    gsub(/%/, "%25");
    gsub(/\?/, "%3F");
    gsub(/#/, "%23");
    printf "file:%s?mode=ro", $0;
  }'
}

NAMED_PEOPLE_FILTER="COALESCE(NULLIF(TRIM(ZDISPLAYNAME),''), NULLIF(TRIM(ZFULLNAME),'')) IS NOT NULL AND ZMERGETARGETPERSON IS NULL AND ZPERSONUUID IS NOT NULL AND TRIM(ZPERSONUUID) != ''"

RO_URI=""
OPEN_ERR_CODE=""
OPEN_ERR_MSG=""

open_ro_photos_db() {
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

  candidate_uri=$(encode_file_uri "$db_path")
  err_file="$TMP_DIR/sqlite.err"
  if run_sqlite "$candidate_uri" "SELECT COUNT(*) FROM ZPERSON WHERE $NAMED_PEOPLE_FILTER;" >/dev/null 2>"$err_file"; then
    RO_URI="$candidate_uri"
    return 0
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

  # Fallback: strictly read-only online backup to private 0700 temp directory when Photos.app holds a lock.
  backup_db="$TMP_DIR/Photos.sqlite"
  if run_sqlite "$candidate_uri" ".backup '$backup_db'" >/dev/null 2>"$err_file"; then
    backup_uri=$(encode_file_uri "$backup_db")
    if run_sqlite "$backup_uri" "SELECT COUNT(*) FROM ZPERSON WHERE $NAMED_PEOPLE_FILTER;" >/dev/null 2>"$err_file"; then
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

if [ "$MODE" = "test" ]; then
  if ! open_ro_photos_db; then
    emit_test_result "false" "true" "false" "0" "$OPEN_ERR_CODE" "$OPEN_ERR_MSG"
    exit 0
  fi
  cnt=$(run_sqlite "$RO_URI" "SELECT COUNT(*) FROM ZPERSON WHERE $NAMED_PEOPLE_FILTER;" 2>/dev/null || printf '0')
  case "$cnt" in
    ''|*[!0-9]*) cnt=0 ;;
  esac
  emit_test_result "true" "true" "true" "$cnt" "" ""
  exit 0
fi

if [ "$MODE" != "extract" ]; then
  usage
fi

if ! open_ro_photos_db; then
  printf '%s: %s\n' "$OPEN_ERR_CODE" "$OPEN_ERR_MSG" >&2
  exit 1
fi

if [ ! -x "$SIPS" ]; then
  printf 'sips_missing: /usr/bin/sips is required\n' >&2
  exit 1
fi

DB_PATH="$LIB_PATH/database/Photos.sqlite"
DB_MTIME=$("$STAT" -f %m "$DB_PATH" 2>/dev/null || printf '0')
case "$DB_MTIME" in
  ''|*[!0-9]*) DB_MTIME=0 ;;
esac

run_sqlite "$RO_URI" "SELECT json_object('type', 'meta', 'named_people', COUNT(*), 'photos_db_mtime', CAST($DB_MTIME AS INTEGER)) FROM ZPERSON WHERE $NAMED_PEOPLE_FILTER;"

emit_crop_json() {
  c_pk="$1"
  c_qual="$2"
  c_kind="$3"
  c_jpg="$4"
  b64=$("$BASE64" < "$c_jpg" | "$TR" -d '\r\n')
  [ -n "$b64" ] || return 1
  prefix=$(run_sqlite "$RO_URI" "SELECT json_object('type', 'crop', 'person_uuid', ZPERSONUUID, 'quality', CAST($c_qual AS REAL), 'source_kind', '$c_kind') FROM ZPERSON WHERE Z_PK = $c_pk;")
  [ -n "$prefix" ] || return 1
  printf '%s,"jpeg_b64":"%s"}\n' "${prefix%\}}" "$b64"
}

resolve_asset_image() {
  r_uuid="$1"
  r_dir="$2"
  r_file="$3"

  if [ -n "$r_uuid" ]; then
    first_char=$(printf '%s' "$r_uuid" | "$AWK" '{print toupper(substr($0, 1, 1))}')
    for deriv_dir in "$LIB_PATH/resources/derivatives/masters/$first_char" "$LIB_PATH/resources/derivatives/$first_char"; do
      if [ -d "$deriv_dir" ]; then
        for cand in "$deriv_dir/${r_uuid}_4_5005_c"* "$deriv_dir/${r_uuid}_1_102_o"* "$deriv_dir/${r_uuid}_1_105_c"* "$deriv_dir/${r_uuid}_1_201_a"*; do
          if [ -f "$cand" ] && [ -r "$cand" ]; then
            printf '%s' "$cand"
            return 0
          fi
        done
      fi
    done
  fi

  if [ -n "$r_file" ]; then
    if [ -n "$r_dir" ]; then
      orig_path="$LIB_PATH/originals/$r_dir/$r_file"
    else
      orig_path="$LIB_PATH/originals/$r_file"
    fi
    if [ -f "$orig_path" ] && [ -r "$orig_path" ]; then
      printf '%s' "$orig_path"
      return 0
    fi
  fi

  if [ -n "$r_uuid" ]; then
    first_char=$(printf '%s' "$r_uuid" | "$AWK" '{print toupper(substr($0, 1, 1))}')
    deriv_dir="$LIB_PATH/resources/derivatives/$first_char"
    if [ -d "$deriv_dir" ]; then
      for cand in "$deriv_dir/${r_uuid}"*; do
        if [ -f "$cand" ] && [ -r "$cand" ]; then
          printf '%s' "$cand"
          return 0
        fi
      done
    fi
  fi

  if [ -n "$r_file" ] && [ -n "$r_dir" ]; then
    deriv_rel="$LIB_PATH/resources/derivatives/$r_dir/$r_file"
    if [ -f "$deriv_rel" ] && [ -r "$deriv_rel" ]; then
      printf '%s' "$deriv_rel"
      return 0
    fi
  fi

  return 1
}

HAS_FACECROP=$(run_sqlite "$RO_URI" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ZFACECROP';" 2>/dev/null || printf '0')
ASSET_TABLE="ZASSET"
HAS_ZASSET=$(run_sqlite "$RO_URI" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ZASSET';" 2>/dev/null || printf '0')
if [ "$HAS_ZASSET" -eq 0 ]; then
  ASSET_TABLE="ZGENERICASSET"
fi
US=$(printf '\037')
CAND_LIMIT=$((MAX_PER_PERSON * 4))

PERSON_PKS=$(run_sqlite "$RO_URI" "SELECT Z_PK FROM ZPERSON WHERE $NAMED_PEOPLE_FILTER ORDER BY Z_PK;")

for pk in $PERSON_PKS; do
  run_sqlite "$RO_URI" "SELECT json_object('type', 'person', 'person_uuid', ZPERSONUUID, 'display_name', COALESCE(NULLIF(TRIM(ZDISPLAYNAME),''), NULLIF(TRIM(ZFULLNAME),'')), 'full_name', COALESCE(TRIM(ZFULLNAME),''), 'person_uri', COALESCE(TRIM(ZPERSONURI),'')) FROM ZPERSON WHERE Z_PK = $pk;"

  extracted=0
  faces_file="$TMP_DIR/faces_${pk}.txt"
  run_sqlite -separator "$US" "$RO_URI" "
    WITH ranked AS (
      SELECT
        COALESCE(a.ZUUID, '') AS auuid,
        COALESCE(a.ZDIRECTORY, '') AS adir,
        COALESCE(a.ZFILENAME, '') AS afile,
        f.ZCENTERX AS cx,
        f.ZCENTERY AS cy,
        f.ZSIZE AS fsize,
        COALESCE(f.ZQUALITY, 0.0) AS qual,
        ROW_NUMBER() OVER (
          PARTITION BY a.Z_PK
          ORDER BY COALESCE(f.ZQUALITY, 0.0) DESC, f.ZSIZE DESC, f.Z_PK ASC
        ) AS rn
      FROM ZDETECTEDFACE f
      JOIN $ASSET_TABLE a ON a.Z_PK = f.ZASSETFORFACE
      WHERE f.ZPERSONFORFACE = $pk
        AND COALESCE(a.ZTRASHEDSTATE, 0) = 0
        AND COALESCE(a.ZHIDDEN, 0) = 0
        AND f.ZSIZE >= 0.04
        AND f.ZCENTERX IS NOT NULL
        AND f.ZCENTERY IS NOT NULL
    )
    SELECT auuid, adir, afile, cx, cy, fsize, qual
    FROM ranked
    WHERE rn = 1
    ORDER BY qual DESC, fsize DESC
    LIMIT $CAND_LIMIT;
  " > "$faces_file" 2>/dev/null || : > "$faces_file"

  while IFS="$US" read -r a_uuid a_dir a_file cx cy fsize qual; do
    [ "$extracted" -lt "$MAX_PER_PERSON" ] || break
    [ -n "$cx" ] && [ -n "$cy" ] && [ -n "$fsize" ] || continue

    src_path=$(resolve_asset_image "$a_uuid" "$a_dir" "$a_file" || true)
    [ -n "$src_path" ] || continue

    dims=$("$SIPS" -g pixelWidth -g pixelHeight "$src_path" 2>/dev/null || true)
    wh=$(printf '%s\n' "$dims" | "$AWK" '/pixelWidth:/{w=$2} /pixelHeight:/{h=$2} END{if(w+0>0 && h+0>0) printf "%d %d", w, h}')
    [ -n "$wh" ] || continue
    img_w=${wh%% *}
    img_h=${wh#* }

    crop_params=$("$AWK" -v W="$img_w" -v H="$img_h" -v cx="$cx" -v cy="$cy" -v sz="$fsize" 'BEGIN {
      ny = 1.0 - cy;
      if (ny < 0) ny = 0;
      if (ny > 1) ny = 1;
      if (cx < 0) cx = 0;
      if (cx > 1) cx = 1;
      maxd = (W > H ? W : H);
      box = int(sz * maxd * 2.2 + 0.5);
      if (box < 16) box = 16;
      cw = (box > W ? W : box);
      ch = (box > H ? H : box);
      left = int(cx * W - cw / 2.0 + 0.5);
      top = int(ny * H - ch / 2.0 + 0.5);
      if (left < 0) left = 0;
      if (top < 0) top = 0;
      if (left + cw > W) left = W - cw;
      if (top + ch > H) top = H - ch;
      if (left < 0) left = 0;
      if (top < 0) top = 0;
      printf "%d %d %d %d", top, left, ch, cw;
    }')
    [ -n "$crop_params" ] || continue
    set -- $crop_params
    c_top="$1"
    c_left="$2"
    c_h="$3"
    c_w="$4"

    crop_jpg="$TMP_DIR/crop.jpg"
    /bin/rm -f "$crop_jpg"
    if "$SIPS" --cropOffset "$c_top" "$c_left" -c "$c_h" "$c_w" -s format jpeg -s formatOptions 85 "$src_path" --out "$crop_jpg" >/dev/null 2>&1; then
      if [ "$c_h" -gt 320 ] || [ "$c_w" -gt 320 ]; then
        "$SIPS" -Z 320 "$crop_jpg" >/dev/null 2>&1 || true
      fi
      if [ -s "$crop_jpg" ] && emit_crop_json "$pk" "$qual" "asset_crop" "$crop_jpg"; then
        extracted=$((extracted + 1))
      fi
    fi
  done < "$faces_file"
  /bin/rm -f "$faces_file"

  if [ "$extracted" -lt "$MAX_PER_PERSON" ] && [ "$HAS_FACECROP" -gt 0 ]; then
    rem=$((MAX_PER_PERSON - extracted))
    fc_file="$TMP_DIR/facecrop_${pk}.txt"
    run_sqlite "$RO_URI" "
      SELECT hex(ZRESOURCEDATA)
      FROM ZFACECROP
      WHERE ZPERSON = $pk
        AND ZRESOURCEDATA IS NOT NULL
        AND length(ZRESOURCEDATA) > 0
      ORDER BY Z_PK
      LIMIT $rem;
    " > "$fc_file" 2>/dev/null || : > "$fc_file"

    while IFS= read -r hex_blob; do
      [ "$extracted" -lt "$MAX_PER_PERSON" ] || break
      [ -n "$hex_blob" ] || continue
      fc_raw="$TMP_DIR/fc.raw"
      fc_jpg="$TMP_DIR/fc.jpg"
      /bin/rm -f "$fc_raw" "$fc_jpg"
      printf '%s' "$hex_blob" | "$XXD" -r -p > "$fc_raw" 2>/dev/null || continue
      [ -s "$fc_raw" ] || continue

      dims=$("$SIPS" -g pixelWidth -g pixelHeight "$fc_raw" 2>/dev/null || true)
      wh=$(printf '%s\n' "$dims" | "$AWK" '/pixelWidth:/{w=$2} /pixelHeight:/{h=$2} END{if(w+0>0 && h+0>0) printf "%d %d", w, h}')
      [ -n "$wh" ] || continue
      fc_w=${wh%% *}
      fc_h=${wh#* }
      if [ "$fc_w" -gt 320 ] || [ "$fc_h" -gt 320 ]; then
        "$SIPS" -Z 320 -s format jpeg -s formatOptions 85 "$fc_raw" --out "$fc_jpg" >/dev/null 2>&1 || continue
      else
        "$SIPS" -s format jpeg -s formatOptions 85 "$fc_raw" --out "$fc_jpg" >/dev/null 2>&1 || continue
      fi
      if [ -s "$fc_jpg" ] && emit_crop_json "$pk" "0.0" "facecrop_blob" "$fc_jpg"; then
        extracted=$((extracted + 1))
      fi
    done < "$fc_file"
    /bin/rm -f "$fc_file"
  fi
done
