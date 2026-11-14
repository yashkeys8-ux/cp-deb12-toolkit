# shellcheck shell=bash
# backup.sh - verified backups, the action journal and restore primitives.
#
# Backups: $CPKIT_STATE/backups/<run>/<seq>/<absolute path>, with a manifest.
# Pristine: the first copy ever taken of a path is kept in $CPKIT_STATE/pristine
#           and never overwritten.
# Journal:  one line per change with the inverse operation. Rollback replays it
#           in reverse. Entries rolled back are recorded in rolled.tsv.

BK_DIR=""
BK_SEQ=0
BK_LAST=""
JOURNAL="$CPKIT_STATE/journal.tsv"
ROLLED="$CPKIT_STATE/rolled.tsv"
JR_SEQ=0
JR_LAST=""
CUR_FINDING="${CUR_FINDING:-manual}"

bk_init() {
  BK_DIR="$CPKIT_STATE/backups/$RUNID"
  mkdir -p -- "$BK_DIR" || return 1
  : >> "$BK_DIR/manifest.tsv"
}

# bk_file PATH -> BK_LAST (backup path, or ABSENT if PATH did not exist).
# Returns non-zero if the copy could not be made AND verified.
bk_file() {
  local p=$1 dest sum="-" pr
  BK_LAST=""
  case "$p" in /*) ;; *) return 1 ;; esac
  if [ -z "$BK_DIR" ]; then bk_init || return 1; fi
  BK_SEQ=$((BK_SEQ + 1))
  if [ ! -e "$p" ] && [ ! -L "$p" ]; then
    BK_LAST="ABSENT"
    printf '%s\t%s\t%s\tabsent\t-\t-\t-\t-\tABSENT\n' "$RUNID" "$BK_SEQ" "$p" >> "$BK_DIR/manifest.tsv"
    return 0
  fi
  dest="$BK_DIR/$(printf '%04d' "$BK_SEQ")$p"
  mkdir -p -- "$(dirname -- "$dest")" || return 1
  cp -a -- "$p" "$dest" || return 1
  if [ -f "$p" ] && [ ! -L "$p" ]; then
    sum=$(sha_file "$p")
    [ -n "$sum" ] && [ "$sum" = "$(sha_file "$dest")" ] || return 1
  elif [ -d "$p" ] && [ ! -L "$p" ]; then
    diff -rq --no-dereference -- "$p" "$dest" >/dev/null 2>&1 || return 1
    sum="dir"
  fi
  pr="$CPKIT_STATE/pristine$p"
  if [ ! -e "$pr" ] && [ ! -L "$pr" ]; then
    mkdir -p -- "$(dirname -- "$pr")" && cp -a -- "$p" "$pr"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$RUNID" "$BK_SEQ" "$p" \
    "$(stat -c '%F	%a	%u	%g' -- "$p" 2>/dev/null)" "$sum" "$dest" >> "$BK_DIR/manifest.tsv"
  BK_LAST=$dest
  return 0
}

# bk_restore BACKUP PATH: put a backup back. Verifies regular files by checksum.
bk_restore() {
  local b=$1 p=$2 tmp
  if [ "$b" = "ABSENT" ]; then
    if [ -d "$p" ] && [ ! -L "$p" ]; then return 1; fi
    if [ -e "$p" ] || [ -L "$p" ]; then rm -f -- "$p" || return 1; fi
    return 0
  fi
  if [ ! -e "$b" ] && [ ! -L "$b" ]; then return 1; fi
  if [ -d "$b" ] && [ ! -L "$b" ]; then
    mkdir -p -- "$p" && cp -a -- "$b/." "$p/"
    return $?
  fi
  tmp="$p.cpkit-restore.$$"
  cp -a -- "$b" "$tmp" || return 1
  mv -f -- "$tmp" "$p" || { rm -f -- "$tmp"; return 1; }
  if [ -f "$b" ] && [ ! -L "$b" ]; then
    [ "$(sha_file "$b")" = "$(sha_file "$p")" ] || return 1
  fi
  return 0
}

# jr_add DESCRIPTION OP [OP-ARG...]: record a change and its inverse operation
jr_add() {
  local desc=$1 spec="" i=0 a
  shift
  for a in "$@"; do
    clean_arg "$a"
    if [ "$i" -gt 0 ]; then spec+=$US; fi
    spec+=$CF
    i=$((i + 1))
  done
  JR_SEQ=$((JR_SEQ + 1))
  JR_LAST="$RUNID.$JR_SEQ"
  clean_field "$desc" 300
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "$RUNID" "$JR_LAST" "${CUR_FINDING:-manual}" "$spec" "$CF" >> "$JOURNAL"
  logf JOURNAL "$JR_LAST ${CUR_FINDING:-manual} $CF"
}

jr_mark_rolled() { printf '%s\t%s\n' "$1" "$(date +%s)" >> "$ROLLED"; }
jr_is_rolled() { [ -r "$ROLLED" ] && grep -q "^$1$TAB" "$ROLLED"; }
