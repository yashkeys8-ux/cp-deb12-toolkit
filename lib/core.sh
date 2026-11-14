# shellcheck shell=bash
# core.sh - shared state, logging, temp files, configuration loading and gates.

CPKIT_VERSION="1.0.0"
CPKIT_STATE="${CPKIT_STATE:-/var/lib/cpkit}"
US=$'\x1f'
TAB=$'\t'
RUNID="${RUNID:-$(date +%Y%m%d-%H%M%S)-$$}"
LOGFILE=""
TMPD=""
CLEANUP_HOOKS=()
CFG_FILE="$CPKIT_STATE/conf/cpkit.conf"
CFG_SHA_FILE="$CPKIT_STATE/conf/confirmed.sha256"

# Scoring-engine paths and names are never touched by any fixer.
SCORING_PATH_RE='^/(opt/(CyberPatriot|cyberpatriot|aeacus|scoring-engine)|etc/(ccs|aeacus)|usr/local/(bin|sbin)/(ccs|CCS|aeacus|phocus))'
SCORING_NAME_RE='^(ccs|CCS|cyberpatriot|CyberPatriot|aeacus|phocus|scoring)'

# Reverse-shell / remote-execution indicators.
RE_STRONG='(/dev/(tcp|udp)/|\b(nc|ncat|netcat|nc\.traditional|nc\.openbsd)\b[^|;]*[[:space:]]-[a-zA-Z]*[ec]\b|\bsocat\b[^|;]*(exec|system):|\b(ba|z|da)?sh[[:space:]]+-i\b|base64[[:space:]]+(-d|--decode)[^|]*\|[[:space:]]*(ba|da)?sh|(curl|wget)[^|;]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|da)?sh|python[0-9.]*[[:space:]]+-c[^;]*socket|perl[[:space:]]+-e[^;]*[Ss]ocket|php[[:space:]]+-r[^;]*fsockopen|ruby[[:space:]]+-rsocket|\bmsfvenom\b|\bmeterpreter\b|\bsliver\b)'
RE_WEAK='(\b(nc|ncat|netcat|socat)\b|base64[[:space:]]+(-d|--decode)|\b(curl|wget)\b|\beval\b|/dev/shm/|\bxxd[[:space:]]+-r\b|openssl[[:space:]]+enc)'

FIND_PRUNE=( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /mnt
             -o -path /media -o -path /var/lib/docker -o -path /var/lib/containerd
             -o -path /opt/CyberPatriot -o -path /opt/aeacus -o -path "$CPKIT_STATE" )

have() { command -v "$1" >/dev/null 2>&1; }

require_root() {
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "cpkit: this mode must run as root:  sudo bash cpkit ..." >&2
    return 1
  fi
  return 0
}

in_list() {
  local x=$1 i
  shift
  for i in "$@"; do
    if [ "$i" = "$x" ]; then return 0; fi
  done
  return 1
}

is_scoring_path() {
  local b=${1##*/}
  if [[ $1 =~ $SCORING_PATH_RE ]]; then return 0; fi
  if [[ $b =~ $SCORING_NAME_RE ]]; then return 0; fi
  return 1
}

logf() {
  local lvl=$1
  shift
  if [ -n "$LOGFILE" ]; then
    printf '%s %s %s\n' "$(date '+%F %T')" "$lvl" "$*" >> "$LOGFILE" 2>/dev/null
  fi
  return 0
}

# run CMD ARGS...: log and execute. Never use for commands carrying secrets.
run() {
  local rc
  logf RUN "$*"
  "$@"
  rc=$?
  if [ "$rc" -ne 0 ]; then logf RC "$rc: $*"; fi
  return "$rc"
}

core_cleanup() {
  local h
  for h in "${CLEANUP_HOOKS[@]}"; do "$h"; done
  case "$TMPD" in
    "$CPKIT_STATE"/tmp/run.*) [ -d "$TMPD" ] && rm -rf -- "$TMPD" ;;
  esac
  return 0
}

# state_init: create the toolkit's private state directory. Root only.
state_init() {
  local d
  require_root || return 1
  umask 077
  for d in "" conf runs backups pristine quarantine score score/items tmp log pam; do
    mkdir -p -- "$CPKIT_STATE/$d" || { echo "cpkit: cannot create $CPKIT_STATE/$d" >&2; return 1; }
  done
  chmod 700 "$CPKIT_STATE"
  LOGFILE="$CPKIT_STATE/log/cpkit.log"
  TMPD=$(mktemp -d "$CPKIT_STATE/tmp/run.XXXXXX") || return 1
  trap core_cleanup EXIT
  trap 'exit 130' INT TERM
  trap 'exit 129' HUP
  logf START "run=$RUNID args=${CPKIT_ARGS:-}"
  return 0
}

mk_tmp() { mktemp "$TMPD/t.XXXXXX"; }

sha_str() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
sha_file() { sha256sum -- "$1" 2>/dev/null | cut -d' ' -f1; }
machine_id() { cat /etc/machine-id 2>/dev/null || hostname; }

# clean_field TEXT [MAX]: result in CF. One line, no tabs/separators, never empty.
clean_field() {
  CF=${1//[$'\t\n\r\x1f']/ }
  CF=${CF:0:${2:-300}}
  if [ -z "$CF" ]; then CF="-"; fi
}
# clean_arg TEXT: result in CF. Like clean_field but may be empty.
clean_arg() {
  CF=${1//[$'\t\n\r\x1f']/ }
  CF=${CF:0:4000}
}

# decode_b64_tokens TEXT: print printable decodings of base64-looking tokens (read-only helper)
decode_b64_tokens() {
  local tok out
  while IFS= read -r tok; do
    [ -n "$tok" ] || continue
    out=$(printf '%s' "$tok" | base64 -d 2>/dev/null | tr -cd '[:print:]\n' | head -c 400)
    if [ "${#out}" -ge 8 ]; then printf '  decoded: %s\n' "$out"; fi
  done < <(printf '%s\n' "$1" | grep -oE '[A-Za-z0-9+/]{24,}={0,2}' | head -n 5)
}

# --------------------------- dpkg ownership ---------------------------------
OWNED_FILE=""
owned_init() {
  if [ -n "$OWNED_FILE" ] && [ -s "$OWNED_FILE" ]; then return 0; fi
  OWNED_FILE="$TMPD/dpkg-owned.txt"
  cat /var/lib/dpkg/info/*.list 2>/dev/null | LC_ALL=C sort -u > "$OWNED_FILE"
}
# is_owned PATH: true if a package ships this path (handles merged /usr)
is_owned() {
  local p=$1 q
  owned_init
  if LC_ALL=C grep -Fxq -- "$p" "$OWNED_FILE"; then return 0; fi
  case "$p" in
    /usr/*) q=${p#/usr} ;;
    *) q="/usr$p" ;;
  esac
  LC_ALL=C grep -Fxq -- "$q" "$OWNED_FILE"
}
# not_owned_filter: stdin paths -> stdout the ones no package ships
not_owned_filter() {
  owned_init
  awk -v O="$OWNED_FILE" '
    BEGIN { while ((getline l < O) > 0) o[l] = 1 }
    { p = $0; q = p; sub(/^\/usr/, "", q)
      if (!(p in o) && !(q in o) && !(("/usr" p) in o)) print }'
}
pkg_installed() {
  dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null | grep -q '^ii'
}
pkg_of() { dpkg -S -- "$1" 2>/dev/null | head -n 1 | cut -d: -f1; }

# --------------------------- configuration ----------------------------------
cfg_reset() {
  CFG_YOU=""
  CFG_ADMINS=(); CFG_USERS=(); CFG_GROUP_ADDS=(); CFG_REQUIRED=()
  CFG_ALLOWED_PKGS=(); CFG_NOTES=(); CFG_UNRESOLVED=(); CFG_SSH_PORTS=()
  CFG_USERS_REVIEWED=0; CFG_SERVICES_REVIEWED=0; CFG_SSH_PASSWORD_AUTH=keep
  CFG_PROBLEMS=(); CFG_LOADED=0
}
cfg_reset

# cfg_load [FILE]: parse KEY=VALUE lines. The file is never sourced.
cfg_load() {
  local f=${1:-$CFG_FILE} line k v
  cfg_reset
  FAILLOCK_DENY=${FAILLOCK_DENY_DEF:-3}; FAILLOCK_INTERVAL=${FAILLOCK_INTERVAL_DEF:-900}; FAILLOCK_UNLOCK=${FAILLOCK_UNLOCK_DEF:-600}
  [ -r "$f" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}
    case "$line" in ''|'#'*) continue ;; esac
    k=${line%%=*}
    v=${line#*=}
    if [ "$k" = "$line" ]; then CFG_PROBLEMS+=("malformed line: $line"); continue; fi
    case "$k" in
      YOU) CFG_YOU=$v ;;
      ADMIN) CFG_ADMINS+=("$v") ;;
      USER) CFG_USERS+=("$v") ;;
      GROUP_ADD) CFG_GROUP_ADDS+=("$v") ;;
      REQUIRED_SERVICE) CFG_REQUIRED+=("$v") ;;
      ALLOWED_PACKAGE) CFG_ALLOWED_PKGS+=("$v") ;;
      SSH_PORT) CFG_SSH_PORTS+=("$v") ;;
      SSH_PASSWORD_AUTH) CFG_SSH_PASSWORD_AUTH=$v ;;
      FAILLOCK_DENY|FAILLOCK_INTERVAL|FAILLOCK_UNLOCK)
        if [[ $v =~ ^[0-9]{1,6}$ ]] && [ "$v" -gt 0 ]; then printf -v "$k" '%s' "$v"
        else CFG_PROBLEMS+=("$k must be a positive number, got '$v'"); fi ;;
      USERS_REVIEWED) CFG_USERS_REVIEWED=$v ;;
      SERVICES_REVIEWED) CFG_SERVICES_REVIEWED=$v ;;
      NOTE) CFG_NOTES+=("$v") ;;
      UNRESOLVED) CFG_UNRESOLVED+=("$v") ;;
      *) CFG_PROBLEMS+=("unknown key: $k") ;;
    esac
  done < "$f"
  CFG_LOADED=1
  cfg_validate
  return 0
}

cfg_validate() {
  local u pair name_re='^[a-z_][a-z0-9_-]*[$]?$'
  if [ -z "$CFG_YOU" ]; then CFG_PROBLEMS+=("YOU is not set (the README '(you)' account)"); fi
  if [ "${#CFG_ADMINS[@]}" -eq 0 ]; then CFG_PROBLEMS+=("no ADMIN entries"); fi
  if [ -n "$CFG_YOU" ] && ! in_list "$CFG_YOU" "${CFG_ADMINS[@]}"; then
    CFG_PROBLEMS+=("YOU ($CFG_YOU) is not listed as ADMIN")
  fi
  for u in "${CFG_ADMINS[@]}" "${CFG_USERS[@]}"; do
    if ! [[ $u =~ $name_re ]]; then CFG_PROBLEMS+=("not a valid login name: '$u'"); fi
  done
  for u in "${CFG_ADMINS[@]}"; do
    if in_list "$u" "${CFG_USERS[@]}"; then CFG_PROBLEMS+=("'$u' is listed as both ADMIN and USER"); fi
  done
  if [ "$(printf '%s\n' "${CFG_ADMINS[@]}" "${CFG_USERS[@]}" | sort | uniq -d | wc -l)" -gt 0 ]; then
    CFG_PROBLEMS+=("duplicate names in ADMIN/USER lists")
  fi
  for pair in "${CFG_GROUP_ADDS[@]}"; do
    if ! [[ $pair =~ ^[a-z_][a-z0-9_-]*:[a-z_][a-z0-9_-]*$ ]]; then
      CFG_PROBLEMS+=("GROUP_ADD must be user:group with valid names, got '$pair'"); continue
    fi
    case "${pair##*:}" in
      sudo|adm|root|shadow|disk|kmem|docker|lxd|libvirt|wheel|admin)
        if ! in_list "${pair%%:*}" "${CFG_ADMINS[@]}"; then
          CFG_PROBLEMS+=("GROUP_ADD '$pair' grants a privileged group to a non-administrator: check the README, then list the account as ADMIN or remove this line")
        fi ;;
    esac
  done
  for u in "${CFG_REQUIRED[@]}"; do
    case "$u" in
      custom:?*) ;;
      *) if ! svc_known "$u"; then CFG_PROBLEMS+=("REQUIRED_SERVICE '$u' is not a known service key (use custom:<unit>[:port/proto])"); fi ;;
    esac
  done
  for u in "${CFG_SSH_PORTS[@]}"; do
    if ! [[ $u =~ ^[0-9]+$ ]]; then CFG_PROBLEMS+=("SSH_PORT must be a number, got '$u'"); fi
  done
  case "$CFG_SSH_PASSWORD_AUTH" in
    keep|yes|no) ;;
    *) CFG_PROBLEMS+=("SSH_PASSWORD_AUTH must be keep, yes or no") ;;
  esac
  for u in "${CFG_UNRESOLVED[@]}"; do CFG_PROBLEMS+=("unresolved: $u"); done
  return 0
}

cfg_confirmed() {
  [ "$CFG_LOADED" = "1" ] || return 1
  [ "${#CFG_PROBLEMS[@]}" -eq 0 ] || return 1
  [ -r "$CFG_SHA_FILE" ] || return 1
  [ "$(cat "$CFG_SHA_FILE")" = "$(sha_file "$CFG_FILE")" ]
}

# gate_ok none|users|services: is the README-derived data needed for this fix confirmed?
gate_ok() {
  case "$1" in
    none) return 0 ;;
    users) cfg_confirmed && [ "$CFG_USERS_REVIEWED" = "1" ] ;;
    services) cfg_confirmed && [ "$CFG_SERVICES_REVIEWED" = "1" ] ;;
    *) return 1 ;;
  esac
}

is_admin() { in_list "$1" "${CFG_ADMINS[@]}"; }
is_authorized() { in_list "$1" "${CFG_ADMINS[@]}" "${CFG_USERS[@]}"; }

# --------------------------- modules ----------------------------------------
MODULES=(users pam ssh persistence network packages docker database web system)

modules_load() {
  local f m
  for f in "$CPKIT_ROOT"/modules/[0-9][0-9]_*.sh; do
    # shellcheck disable=SC1090
    . "$f" || { echo "cpkit: failed to load $f" >&2; return 1; }
  done
  for m in "${MODULES[@]}"; do
    CUR_MOD=$m
    "mod_${m}_types"
  done
  registry_check
}

# run_detect OUTDIR [MODULE...]: run detectors, writing findings/inventory/evidence to OUTDIR
run_detect() {
  local out=$1 m
  shift
  mkdir -p -- "$out/evidence" || return 1
  FINDINGS_OUT="$out/findings.tsv"
  INVENTORY_OUT="$out/inventory.txt"
  EVID_DIR="$out/evidence"
  : > "$FINDINGS_OUT"
  : > "$INVENTORY_OUT"
  EMITTED=()
  for m in "${MODULES[@]}"; do
    if [ "$#" -gt 0 ] && ! in_list "$m" "$@"; then continue; fi
    CUR_MOD=$m
    if "mod_${m}_applicable"; then
      [ "${CPKIT_QUIET:-0}" = "1" ] || ui_info "scanning: $m"
      "mod_${m}_detect"
    else
      inv "$m" "module not applicable on this system (component not installed)"
    fi
  done
  return 0
}

latest_run() { cat "$CPKIT_STATE/runs/LATEST" 2>/dev/null; }
