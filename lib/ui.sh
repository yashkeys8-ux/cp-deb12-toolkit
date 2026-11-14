# shellcheck shell=bash
# ui.sh - terminal output and prompts. Prompts read from /dev/tty and default
# to the safe answer when no terminal is available.

if [ -t 1 ]; then
  C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'; C_BLU=$'\033[34m'
  C_MAG=$'\033[35m'; C_CYN=$'\033[36m'; C_BLD=$'\033[1m'; C_DIM=$'\033[2m'; C_OFF=$'\033[0m'
else
  C_RED=""; C_GRN=""; C_YEL=""; C_BLU=""; C_MAG=""; C_CYN=""; C_BLD=""; C_DIM=""; C_OFF=""
fi

ui_title() { printf '\n%s== %s ==%s\n' "$C_BLD$C_CYN" "$*" "$C_OFF"; }
ui_h2()    { printf '\n%s-- %s --%s\n' "$C_BLD" "$*" "$C_OFF"; }
ui_info()  { printf '%s[*]%s %s\n' "$C_BLU" "$C_OFF" "$*"; }
ui_ok()    { printf '%s[+]%s %s\n' "$C_GRN" "$C_OFF" "$*"; logf OK "$*"; }
ui_warn()  { printf '%s[!]%s %s\n' "$C_YEL" "$C_OFF" "$*" >&2; logf WARN "$*"; }
ui_err()   { printf '%s[x]%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; logf ERR "$*"; }
ui_kv()    { printf '  %s%-18s%s %s\n' "$C_DIM" "$1" "$C_OFF" "$2"; }
ui_hr()    { printf '%s\n' "------------------------------------------------------------------------"; }

class_color() {
  case "$1" in
    malicious) printf '%s' "$C_RED" ;;
    suspicious) printf '%s' "$C_YEL" ;;
    policy) printf '%s' "$C_BLU" ;;
    admin|user) printf '%s' "$C_GRN" ;;
    unlisted|unknown) printf '%s' "$C_MAG" ;;
    *) printf '%s' "" ;;
  esac
}

tier_text() {
  case "$1" in
    1) echo "verified on your own images (score tracker)" ;;
    2) echo "confirmed on another image's scoring report (write-up)" ;;
    3) echo "claimed by the tr2 script or the Week 09 training material (unverified)" ;;
    *) echo "hypothetical (good practice, no scoring evidence)" ;;
  esac
}

undo_text() {
  case "$1" in
    auto) echo "automatic rollback from backup/journal" ;;
    partial) echo "best-effort rollback; some effects need manual recovery" ;;
    manual) echo "NOT automatically reversible; manual recovery notes are journaled" ;;
    *) echo "report only, no change made" ;;
  esac
}

# ui_table: stdin TSV -> aligned columns (dependency-free)
ui_table() {
  awk -F'\t' '
    { n = NF > n ? NF : n
      for (i = 1; i <= NF; i++) { c[NR, i] = $i; if (length($i) > w[i]) w[i] = length($i) }
      r = NR }
    END {
      for (j = 1; j <= r; j++) {
        line = ""
        for (i = 1; i <= n; i++) line = line sprintf("%-" (w[i] + 2) "s", c[j, i])
        sub(/[ ]+$/, "", line); print "  " line
        if (j == 1) { d = ""; for (i = 1; i <= n; i++) { s = ""; for (k = 0; k < w[i]; k++) s = s "-"; d = d s "  " } print "  " d }
      }
    }'
}

have_tty() { [ -r /dev/tty ] && [ -w /dev/tty ]; }

# ask_yn PROMPT [default y|n]
ask_yn() {
  local p=$1 d=${2:-n} a="" hint='[y/N]'
  if [ "$d" = "y" ]; then hint='[Y/n]'; fi
  if have_tty; then
    read -r -p "$p $hint " a < /dev/tty || a=""
  fi
  a=${a:-$d}
  case "$a" in y|Y|yes|YES|Yes) return 0 ;; esac
  return 1
}

# ask_key PROMPT VALIDCHARS -> REPLY_KEY (first valid char; 'q' if no tty)
ask_key() {
  local p=$1 valid=$2 k=""
  REPLY_KEY="q"
  have_tty || return 1
  while :; do
    read -r -n 1 -p "$p " k < /dev/tty || { echo; return 1; }
    echo
    case "$k" in
      "") continue ;;
    esac
    if [[ $valid == *"$k"* ]]; then REPLY_KEY=$k; return 0; fi
    echo "  choose one of: $valid"
  done
}

# ask_typed PROMPT EXPECTED: true only if the operator types EXPECTED exactly
ask_typed() {
  local p=$1 want=$2 a=""
  have_tty || return 1
  read -r -p "$p " a < /dev/tty || return 1
  [ "$a" = "$want" ]
}

# ask_line PROMPT -> REPLY_LINE
ask_line() {
  REPLY_LINE=""
  have_tty || return 1
  read -r -p "$1 " REPLY_LINE < /dev/tty
}

# ask_secret PROMPT -> REPLY_SECRET (not echoed, never logged)
ask_secret() {
  REPLY_SECRET=""
  have_tty || return 1
  read -r -s -p "$1 " REPLY_SECRET < /dev/tty
  echo
}

pause() {
  local _x
  if have_tty; then read -r -p "Press Enter to continue " _x < /dev/tty; fi
  return 0
}

show_file() {
  if [ -r "$1" ]; then sed -n "1,${2:-40}p" "$1" | sed 's/^/    /'; fi
}
