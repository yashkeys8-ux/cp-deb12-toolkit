# shellcheck shell=bash
# 20_pam.sh - PAM and password-policy auditing, and guarded PAM changes.
#
# Every change to the PAM stack runs inside a transaction:
#   preflight   second root shell confirmed, pam-auth-update present, stack linted
#   backup      /etc/pam.d /etc/security /usr/share/pam-configs /var/lib/pam copied
#               as a directory tree (verified with diff) plus an archive
#   restore.sh  standalone script next to the backup; needs only /bin/sh and cp
#   dead-man    transient systemd timer that runs restore.sh unless cancelled
#   change      one change; pam-auth-update profiles, or one targeted line edit
#   lint        pam_unix/pam_deny/pam_permit present, modules exist, jumps in range
#   live test   the operator authenticates in the second terminal and confirms
#   commit/abort
# No file in /etc/pam.d is ever replaced by a template.
#
# LIMITS (see docs/RECOVERY.md): the timer does not survive a reboot; restore can
# fail on a full or read-only filesystem; passwords changed under a new policy
# are not reverted by restoring configuration. NOT RUNTIME-TESTED.

PAM_TXN_DIR=""
PAM_TXN_OPEN=0
PAM_DEADMAN=0
PAM_MARKER="$CPKIT_STATE/pam/IN_PROGRESS"
PAM_COMMON=(common-auth common-account common-password common-session)
PAM_SEC_DIRS=()

mod_pam_applicable() { [ -d /etc/pam.d ]; }

mod_pam_types() {
  deftype pam.nullok             policy     2 med  none fxm_pam_remove_nullok    auto    "Remove nullok from pam_unix lines (guarded PAM transaction)"
  deftype pam.pwquality_missing  policy     2 med  none fxm_pam_enable_pwquality partial "Install libpam-pwquality and enable it through pam-auth-update (guarded)"
  deftype pam.minlen_inline      policy     2 med  none fxm_pam_inline_minlen    auto    "Add minlen=$PW_MINLEN to the pam_pwquality line in common-password (guarded)"
  deftype pam.pwquality_conf     policy     2 low  none fx_kv                    auto    "Set the value in /etc/security/pwquality.conf"
  deftype pam.history_missing    policy     3 med  none fxm_pam_enable_pwhistory auto    "Enable password history (pam_pwhistory) with a pam-auth-update profile (guarded)"
  deftype pam.faillock_missing   policy     3 high none fxm_pam_enable_faillock  auto    "Enable account lockout (pam_faillock) with pam-auth-update profiles in common-auth and common-account; never for root (guarded)"
  deftype pam.faillock_conf      policy     3 low  none fx_kv                    auto    "Set the lockout value in /etc/security/faillock.conf"
  deftype pam.suspicious_line    suspicious 4 high none fxm_pam_remove_line      auto    "Remove the suspicious PAM line (guarded PAM transaction)"
  deftype pam.unowned_module     suspicious 4 high none none                     none    "PAM module file not shipped by any package: investigate; removing a referenced module breaks logins"
  deftype pam.stack_unmanaged    suspicious 4 med  none none                     none    "common-* file lacks pam-auth-update markers: it was replaced by hand; compare with a clean Debian 12 file"
  deftype logindefs.setting      policy     2 low  none fx_kv                    auto    "Set the value in /etc/login.defs"
}

_pam_sec_dirs() {
  local d r seen=" "
  PAM_SEC_DIRS=()
  while IFS= read -r d; do
    r=$(readlink -f -- "$d")
    case "$seen" in *" $r "*) continue ;; esac
    seen+="$r "
    PAM_SEC_DIRS+=("$r")
  done < <(find /usr/lib /lib /usr/lib64 /lib64 -maxdepth 3 -type d -name security 2>/dev/null)
}

pam_module_exists() {
  local m=$1 d
  case "$m" in /*) [ -e "$m" ]; return $? ;; esac
  [ "${#PAM_SEC_DIRS[@]}" -gt 0 ] || _pam_sec_dirs
  for d in "${PAM_SEC_DIRS[@]}"; do
    if [ -e "$d/$m" ]; then return 0; fi
  done
  return 1
}

_pam_has() { grep -qE "^[^#]*$2" "/etc/pam.d/$1" 2>/dev/null; }

# pam_lint: print problems; return 0 only if the stack looks structurally sound
pam_lint() {
  local f probs=0 i total sk mod
  local -a act
  for f in "${PAM_COMMON[@]}"; do
    if [ ! -s "/etc/pam.d/$f" ]; then echo "missing or empty: /etc/pam.d/$f"; probs=$((probs + 1)); continue; fi
    mapfile -t act < <(grep -vE '^[[:space:]]*(#|$|@include)' "/etc/pam.d/$f")
    total=${#act[@]}
    case "$f" in
      common-auth|common-account|common-password)
        printf '%s\n' "${act[@]}" | grep -q 'pam_unix\.so' || { echo "$f: no pam_unix.so line"; probs=$((probs + 1)); }
        printf '%s\n' "${act[@]}" | grep -q 'pam_deny\.so' || { echo "$f: no pam_deny.so line"; probs=$((probs + 1)); }
        printf '%s\n' "${act[@]}" | grep -q 'pam_permit\.so' || { echo "$f: no pam_permit.so line"; probs=$((probs + 1)); }
        ;;
    esac
    for ((i = 0; i < total; i++)); do
      if [[ ${act[i]} =~ success=([0-9]+) ]]; then
        sk=${BASH_REMATCH[1]}
        if [ $((i + sk)) -ge $((total - 1)) ]; then
          echo "$f: 'success=$sk' on active line $((i + 1)) jumps past the end of the stack"
          probs=$((probs + 1))
        fi
      fi
    done
  done
  while IFS= read -r mod; do
    [ -n "$mod" ] || continue
    if ! pam_module_exists "$mod"; then echo "referenced module not found on disk: $mod"; probs=$((probs + 1)); fi
  done < <(grep -hvE '^[[:space:]]*(#|$)' /etc/pam.d/* 2>/dev/null | grep -oE '(/[^[:space:]]+/)?pam_[a-z0-9_]+\.so' | sort -u)
  [ "$probs" -eq 0 ]
}

_pwq_get() {
  cat /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf 2>/dev/null \
    | awk -F= -v k="$1" '{ key = $1; gsub(/[ \t]/, "", key); if (key == k) { v = $2; gsub(/[ \t]/, "", v); val = v } } END { print val }'
}
# _pwq_file KEY: the file whose active line sets the effective value (the last
# one read), so that a fix there takes effect; the main file if none sets it
_pwq_file() {
  local f last=/etc/security/pwquality.conf
  for f in /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf; do
    [ -f "$f" ] || continue
    if grep -qE "^[[:space:]]*$1[[:space:]]*=" "$f"; then last=$f; fi
  done
  printf '%s' "$last"
}
_fl_get() { awk -F= -v k="$1" '{ key = $1; gsub(/[ \t]/, "", key); if (key == k) { v = $2; gsub(/[ \t]/, "", v); val = v } } END { print val }' /etc/security/faillock.conf 2>/dev/null; }
_ld_get() { awk -v k="$1" '$1 == k { v = $2 } END { print v }' /etc/login.defs 2>/dev/null; }

mod_pam_detect() {
  local f ev v k n line body cp=/etc/pam.d/common-password base inline so d want
  _pam_sec_dirs

  for f in "${PAM_COMMON[@]}"; do
    [ -r "/etc/pam.d/$f" ] || continue
    if ! grep -q 'pam-auth-update' "/etc/pam.d/$f"; then
      emit pam.stack_unmanaged "$f" "/etc/pam.d/$f has no pam-auth-update markers (replaced by hand?)" "$(sed -n '1,30p' "/etc/pam.d/$f")"
    fi
  done
  if ! ev=$(pam_lint); then inv pam "PAM stack lint problems: $(printf '%s' "$ev" | tr '\n' ';')"; fi

  ev=$(grep -nHE '^[^#]*pam_unix\.so.*\bnullok' /etc/pam.d/* 2>/dev/null)
  if [ -n "$ev" ]; then
    emit pam.nullok nullok "pam_unix accepts empty passwords (nullok)" "$ev"
  fi

  if ! _pam_has common-password 'pam_pwquality\.so'; then
    emit pam.pwquality_missing pwq "Password complexity module (pam_pwquality) is not in common-password" \
      "libpam-pwquality installed: $(pkg_installed libpam-pwquality && echo yes || echo no)
$(grep -vE '^[[:space:]]*(#|$)' "$cp" 2>/dev/null)"
  else
    inline=$(grep -E '^[^#]*pam_pwquality\.so' "$cp" | grep -oE 'minlen=[0-9]+' | head -n 1 | cut -d= -f2)
    if [ -z "$inline" ] || [ "$inline" -lt "$PW_MINLEN" ]; then
      emit pam.minlen_inline minlen "pam_pwquality line has no minlen>=$PW_MINLEN (some checks read the PAM line itself)" \
        "$(grep -nE '^[^#]*pam_pwquality\.so' "$cp")"
    fi
  fi

  v=$(_pwq_get minlen)
  if ! [[ $v =~ ^[0-9]+$ ]] || [ "$v" -lt "$PW_MINLEN" ]; then
    emit pam.pwquality_conf minlen "pwquality.conf: minlen is '${v:-unset}' (want $PW_MINLEN)" "effective minlen: ${v:-unset}   set in: $(_pwq_file minlen)" \
      "$(_pwq_file minlen)" eqsp minlen "$PW_MINLEN"
  fi
  for k in dcredit ucredit lcredit ocredit; do
    v=$(_pwq_get "$k")
    if ! [[ $v =~ ^-[0-9]+$ ]]; then
      EMIT_TIER=3 emit pam.pwquality_conf "$k" "pwquality.conf: $k is '${v:-unset}' (want -1: require that character class)" "effective $k: ${v:-unset}   set in: $(_pwq_file "$k")" \
        "$(_pwq_file "$k")" eqsp "$k" -1
    fi
  done

  if ! grep -qE '^[^#]*(pam_pwhistory\.so|pam_unix\.so.*remember=)' "$cp" 2>/dev/null; then
    emit pam.history_missing hist "No password history is enforced (pam_pwhistory / remember=)" "$(grep -vE '^[[:space:]]*(#|$)' "$cp" 2>/dev/null)"
  fi
  # The training material's literal recipe (replace 'pam_permit.so' lines with a
  # bare 'pam_faillock.so') is NOT used: on Debian 12 the permit line in
  # common-auth is reached only after a successful pam_unix, so failures never
  # reach it and nothing is counted. See docs/AUDIT_PHASE2.md.
  if ! _pam_has common-auth 'pam_faillock\.so' || ! _pam_has common-account 'pam_faillock\.so'; then
    emit pam.faillock_missing faillock "Account lockout (pam_faillock) is not configured in common-auth and common-account" \
      "common-auth:
$(grep -vE '^[[:space:]]*(#|$)' /etc/pam.d/common-auth 2>/dev/null)
common-account:
$(grep -vE '^[[:space:]]*(#|$)' /etc/pam.d/common-account 2>/dev/null)"
  else
    for k in deny fail_interval unlock_time; do
      v=$(_fl_get "$k")
      case "$k" in
        deny) want=$FAILLOCK_DENY
              if [[ $v =~ ^[0-9]+$ ]] && [ "$v" -ge 1 ] && [ "$v" -le "$want" ]; then continue; fi ;;
        fail_interval) want=$FAILLOCK_INTERVAL
              if [[ $v =~ ^[0-9]+$ ]] && [ "$v" -ge "$want" ]; then continue; fi ;;
        unlock_time) want=$FAILLOCK_UNLOCK
              if [[ $v =~ ^[0-9]+$ ]] && { [ "$v" -ge "$want" ] || [ "$v" -eq 0 ]; }; then continue; fi ;;
      esac
      emit pam.faillock_conf "$k" "faillock.conf: $k is '${v:-unset}' (want $want)" \
        "/etc/security/faillock.conf: $k=${v:-unset}; inline PAM options: $(grep -hoE 'pam_faillock\.so.*' /etc/pam.d/common-auth 2>/dev/null | tr '\n' ';')" \
        /etc/security/faillock.conf eqsp "$k" "$want"
    done
    if grep -qE '^[[:space:]]*even_deny_root' /etc/security/faillock.conf 2>/dev/null; then
      inv pam "faillock.conf sets even_deny_root: root can be locked out"
    fi
  fi

  for f in /etc/pam.d/*; do
    [ -f "$f" ] || continue
    base=${f##*/}
    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      if printf '%s' "$body" | grep -Eq '^[[:space:]]*(auth|account)[[:space:]]+sufficient[[:space:]]+pam_permit\.so'; then
        EMIT_CLASS=malicious emit_line pam.suspicious_line "PAM: pam_permit as 'sufficient' in $f lets anyone through" "$f" "$n" "$body"
      elif printf '%s' "$body" | grep -q 'pam_exec\.so'; then
        emit_line pam.suspicious_line "PAM: pam_exec runs a command during authentication in $f" "$f" "$n" "$body"
      elif printf '%s' "$body" | grep -Eq '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_succeed_if\.so'; then
        emit_line pam.suspicious_line "PAM: pam_succeed_if as 'sufficient' in $f can bypass the password" "$f" "$n" "$body"
      elif printf '%s' "$body" | grep -q 'pam_rootok\.so'; then
        case "$base" in
          su|su-l|chfn|chsh|runuser|runuser-l|chpasswd|newusers|groupmems) ;;
          *) emit_line pam.suspicious_line "PAM: pam_rootok used in unexpected service file $f" "$f" "$n" "$body" ;;
        esac
      else
        so=$(printf '%s' "$body" | grep -oE '/[^[:space:]]+\.so' | head -n 1)
        if [ -n "$so" ]; then
          d=$(readlink -f -- "$(dirname -- "$so")" 2>/dev/null)
          if ! in_list "$d" "${PAM_SEC_DIRS[@]}"; then
            emit_line pam.suspicious_line "PAM: module loaded from a non-standard path in $f" "$f" "$n" "$body"
          fi
        fi
      fi
    done < <(active_lines "$f")
  done

  for d in "${PAM_SEC_DIRS[@]}"; do
    for so in "$d"/*.so; do
      [ -f "$so" ] || continue
      if ! is_owned "$so"; then
        emit pam.unowned_module "$so" "PAM module not shipped by any package: $so" "$(ls -l -- "$so")
referenced by: $(grep -lE "^[^#]*${so##*/}" /etc/pam.d/* 2>/dev/null | tr '\n' ' ')"
      fi
    done
  done

  v=$(_ld_get PASS_MAX_DAYS)
  if ! [[ $v =~ ^[0-9]+$ ]] || [ "$v" -gt "$PW_MAX_DAYS" ]; then
    EMIT_TIER=3 emit logindefs.setting PASS_MAX_DAYS "login.defs: PASS_MAX_DAYS is '${v:-unset}' (want $PW_MAX_DAYS)" "PASS_MAX_DAYS ${v:-unset}" /etc/login.defs tab PASS_MAX_DAYS "$PW_MAX_DAYS"
  fi
  v=$(_ld_get PASS_MIN_DAYS)
  if ! [[ $v =~ ^[0-9]+$ ]] || [ "$v" -lt "$PW_MIN_DAYS" ]; then
    emit logindefs.setting PASS_MIN_DAYS "login.defs: PASS_MIN_DAYS is '${v:-unset}' (want $PW_MIN_DAYS)" "PASS_MIN_DAYS ${v:-unset}" /etc/login.defs tab PASS_MIN_DAYS "$PW_MIN_DAYS"
  fi
  v=$(_ld_get PASS_WARN_AGE)
  if ! [[ $v =~ ^[0-9]+$ ]] || [ "$v" -lt 7 ]; then
    EMIT_TIER=3 emit logindefs.setting PASS_WARN_AGE "login.defs: PASS_WARN_AGE is '${v:-unset}' (want $PW_WARN_DAYS)" "PASS_WARN_AGE ${v:-unset}" /etc/login.defs tab PASS_WARN_AGE "$PW_WARN_DAYS"
  fi
  v=$(_ld_get ENCRYPT_METHOD)
  case "$v" in
    YESCRYPT|SHA512|yescrypt|sha512) ;;
    *) EMIT_TIER=4 emit logindefs.setting ENCRYPT_METHOD "login.defs: ENCRYPT_METHOD is '${v:-unset}' (want YESCRYPT)" "ENCRYPT_METHOD ${v:-unset}" /etc/login.defs tab ENCRYPT_METHOD YESCRYPT ;;
  esac
  inv pam "PASS_MIN_LEN in login.defs is ignored by Debian's PAM-based tools; minimum length is enforced through pwquality"
}

# ------------------------------ transaction ----------------------------------

_pam_write_restore() {
  {
    echo '#!/bin/sh'
    echo '# cpkit standalone PAM restore. Needs only /bin/sh and cp. Safe to run more than once.'
    echo '# From recovery mode:  mount -o remount,rw /  &&  sh <this file>'
    printf "B='%s/tree'\n" "$PAM_TXN_DIR"
    printf "MARKER='%s'\n" "$PAM_MARKER"
    printf "LOG='%s/restore.log'\n" "$PAM_TXN_DIR"
    cat <<'EOS'
rc=0
for d in /etc/pam.d /etc/security /usr/share/pam-configs /var/lib/pam; do
  if [ -d "$B$d" ]; then
    mkdir -p "$d"
    cp -a "$B$d/." "$d/" || rc=1
  fi
done
for f in /usr/share/pam-configs/cpkit-*; do
  [ -e "$f" ] || continue
  [ -e "$B$f" ] || rm -f "$f"
done
if [ "$rc" -eq 0 ]; then rm -f "$MARKER"; fi
echo "$(date) restore reason=${1:-manual} rc=$rc" >> "$LOG" 2>/dev/null
if [ "$rc" -eq 0 ]; then
  echo "PAM configuration restored from $B"
else
  echo "PAM restore had ERRORS. Copy the files from $B by hand."
fi
exit "$rc"
EOS
  } > "$PAM_TXN_DIR/restore.sh"
  [ -s "$PAM_TXN_DIR/restore.sh" ]
}

_pam_disarm() {
  if [ "$PAM_DEADMAN" = "1" ]; then
    systemctl stop cpkit-pam-deadman.timer >/dev/null 2>&1
    PAM_DEADMAN=0
  fi
}

pam_txn_abort() {
  [ -n "$PAM_TXN_DIR" ] || return 0
  ui_warn "restoring the previous PAM configuration from $PAM_TXN_DIR/tree"
  if sh "$PAM_TXN_DIR/restore.sh" abort; then
    if diff -rq --no-dereference /etc/pam.d "$PAM_TXN_DIR/tree/etc/pam.d" >/dev/null 2>&1; then
      ui_ok "PAM configuration is identical to the backup"
    else
      ui_warn "/etc/pam.d differs from the backup after restore; inspect: diff -r /etc/pam.d $PAM_TXN_DIR/tree/etc/pam.d"
    fi
  else
    ui_err "PAM RESTORE FAILED. Do not close your root shell. Copy files back by hand from $PAM_TXN_DIR/tree"
  fi
  _pam_disarm
  PAM_TXN_OPEN=0
}

# registered as an exit hook: an interrupted transaction is rolled back
pam_txn_cleanup() {
  if [ "$PAM_TXN_OPEN" = "1" ]; then
    ui_err "interrupted during a PAM change"
    pam_txn_abort
  fi
}
CLEANUP_HOOKS+=(pam_txn_cleanup)

pam_txn_begin() {
  local d shells out
  fx_begin || return $?
  if [ "$PAM_TXN_OPEN" = "1" ]; then ui_err "a PAM transaction is already open"; return 1; fi
  if [ -e "$PAM_MARKER" ]; then
    ui_err "an earlier PAM change was interrupted. Restore first: sh $(cat "$PAM_MARKER")/restore.sh"; return 1
  fi
  have pam-auth-update || { ui_err "pam-auth-update not found; not touching PAM"; return 1; }
  _pam_sec_dirs

  ui_warn "PAM CHANGE. A mistake here can lock every account out of this machine."
  echo "  Before continuing:"
  echo "    1. A VM snapshot exists."
  echo "    2. A SECOND terminal has a root shell open (sudo -i) and stays open."
  echo "    3. You know the recovery steps in docs/RECOVERY.md."
  shells=$(ps -eo uid=,tty=,comm= 2>/dev/null | awk '$1 == 0 && $2 != "?" && $3 ~ /^(bash|sh|dash|zsh)$/ { print $2 }' | sort -u | wc -l | tr -d ' ')
  if [ "${shells:-0}" -lt 2 ]; then ui_warn "I can only see root shells on ${shells:-0} terminal(s). Open another one now."; fi
  ask_typed "  Type exactly: I HAVE A SECOND ROOT SHELL" "I HAVE A SECOND ROOT SHELL" || { ui_info "PAM change cancelled"; return 1; }

  if ! out=$(pam_lint); then
    ui_warn "the PAM stack already has problems BEFORE any change:"
    printf '%s\n' "$out" | sed 's/^/    /'
    ask_yn "  Continue anyway?" n || return 1
  fi

  PAM_TXN_DIR="$CPKIT_STATE/pam/$RUNID-$(date +%s)"
  mkdir -p -- "$PAM_TXN_DIR/tree" || return 1
  for d in /etc/pam.d /etc/security /usr/share/pam-configs /var/lib/pam; do
    [ -d "$d" ] || continue
    if ! { mkdir -p -- "$PAM_TXN_DIR/tree$(dirname -- "$d")" && cp -a -- "$d" "$PAM_TXN_DIR/tree$d"; }; then
      ui_err "backup of $d failed; PAM not touched"; return 1
    fi
    if ! diff -rq --no-dereference -- "$d" "$PAM_TXN_DIR/tree$d" >/dev/null 2>&1; then
      ui_err "backup of $d could not be verified; PAM not touched"; return 1
    fi
  done
  if ! { tar -C "$PAM_TXN_DIR" -czf "$PAM_TXN_DIR/tree.tgz" tree 2>/dev/null && tar -tzf "$PAM_TXN_DIR/tree.tgz" >/dev/null 2>&1; }; then
    ui_warn "the archive copy failed (the verified directory copy is intact)"
  fi
  _pam_write_restore || { ui_err "could not write the restore script; PAM not touched"; return 1; }
  printf '%s\n' "$PAM_TXN_DIR" > "$PAM_MARKER" || return 1
  PAM_TXN_OPEN=1
  ui_info "backup: $PAM_TXN_DIR/tree    restore: sh $PAM_TXN_DIR/restore.sh"

  PAM_DEADMAN=0
  if have systemd-run; then
    systemctl stop cpkit-pam-deadman.timer >/dev/null 2>&1
    systemctl reset-failed cpkit-pam-deadman.service >/dev/null 2>&1
    if systemd-run --quiet --unit=cpkit-pam-deadman --on-active="${PAM_DEADMAN_SECS}s" \
         /bin/sh "$PAM_TXN_DIR/restore.sh" deadman >/dev/null 2>&1; then
      PAM_DEADMAN=1
      ui_info "safety timer armed: the old PAM config is restored in $((PAM_DEADMAN_SECS / 60)) minutes unless you confirm"
    fi
  fi
  if [ "$PAM_DEADMAN" = "0" ]; then
    ui_warn "no safety timer could be armed; recovery depends on your second root shell"
    ask_yn "  Continue without the timer?" n || { pam_txn_abort; return 1; }
  fi
  return 0
}

# pam_txn_finish DESC: lint, live test, then commit or abort
pam_txn_finish() {
  local desc=$1 out
  if ! out=$(pam_lint); then
    ui_err "PAM stack check FAILED after the change:"
    printf '%s\n' "$out" | sed 's/^/    /'
    pam_txn_abort
    return 1
  fi
  ui_ok "static PAM stack check passed"
  if have pamtester && [ -n "$CFG_YOU" ]; then
    if ! pamtester login "$CFG_YOU" acct_mgmt >/dev/null 2>&1; then
      ui_err "pamtester account check failed for $CFG_YOU"
      pam_txn_abort
      return 1
    fi
    ui_ok "pamtester account check passed"
  fi
  echo
  echo "  NOW TEST in your SECOND terminal, as a normal administrator (not root):"
  echo "      sudo -k ; sudo -v              must ask for the password and accept it"
  echo "      su - ${CFG_YOU:-<you>} -c true          must accept the password"
  echo "  If SSH is a required service also test:  ssh <user>@localhost"
  echo "  A wrong password must still be REJECTED."
  ask_key "  Result of the login tests?  [p]assed   [f]ailed or unsure:" "pf" || REPLY_KEY=f
  if [ "$REPLY_KEY" != "p" ]; then
    pam_txn_abort
    return 1
  fi
  if [ ! -e "$PAM_MARKER" ] || grep -q 'reason=deadman' "$PAM_TXN_DIR/restore.log" 2>/dev/null; then
    ui_err "the safety timer already restored the old configuration; this change was NOT kept. Run it again."
    _pam_disarm
    PAM_TXN_OPEN=0
    return 1
  fi
  _pam_disarm
  rm -f -- "$PAM_MARKER"
  PAM_TXN_OPEN=0
  jr_add "$desc" pam_restore "$PAM_TXN_DIR"
  ui_ok "PAM change kept. Do not close the second root shell until you have also tested a fresh login."
  return 0
}

_pam_sed() {  # FILE SCRIPT: in-place edit inside an open transaction
  [ "$PAM_TXN_OPEN" = "1" ] || return 1
  sed -i -E "$2" "$1"
}

# ------------------------------ fixers ---------------------------------------

fxm_pam_remove_nullok() {
  local f
  pam_txn_begin || return 1
  for f in /etc/pam.d/*; do
    [ -f "$f" ] || continue
    grep -qE '^[^#]*pam_unix\.so.*\bnullok' "$f" || continue
    if ! _pam_sed "$f" '/^[[:space:]]*#/! { /pam_unix\.so/ s/[[:space:]]+nullok(_secure)?\b//g; }'; then
      pam_txn_abort; return 1
    fi
  done
  pam_txn_finish "removed nullok from pam_unix"
}

fxm_pam_enable_pwquality() {
  pam_txn_begin || return 1
  if ! pkg_installed libpam-pwquality; then
    apt_update_once
    if ! DEBIAN_FRONTEND=noninteractive run apt-get install "${APT_OPTS[@]}" libpam-pwquality; then
      ui_err "could not install libpam-pwquality"; pam_txn_abort; return 1
    fi
    jr_add "installed libpam-pwquality" manual "to undo: apt-get purge libpam-pwquality"
  fi
  if ! _pam_has common-password 'pam_pwquality\.so'; then
    DEBIAN_FRONTEND=noninteractive run pam-auth-update --package --enable pwquality
  fi
  if ! _pam_has common-password 'pam_pwquality\.so'; then
    ui_err "pam-auth-update did not add pam_pwquality (the stack is probably locally modified). Not forcing it."
    pam_txn_abort; return 1
  fi
  pam_txn_finish "enabled pam_pwquality"
}

fxm_pam_inline_minlen() {
  local f=/etc/pam.d/common-password
  _pam_has common-password 'pam_pwquality\.so' || { ui_err "pam_pwquality is not enabled yet; apply that fix first"; return 1; }
  pam_txn_begin || return 1
  if grep -qE '^[^#]*pam_pwquality\.so.*\bminlen=' "$f"; then
    _pam_sed "$f" '/^[[:space:]]*#/! { /pam_pwquality\.so/ s/\bminlen=[0-9]+/minlen='"$PW_MINLEN"'/; }' || { pam_txn_abort; return 1; }
  else
    _pam_sed "$f" '/^[[:space:]]*#/! { /pam_pwquality\.so/ s/[[:space:]]*$/ minlen='"$PW_MINLEN"'/; }' || { pam_txn_abort; return 1; }
  fi
  pam_txn_finish "added minlen=$PW_MINLEN to pam_pwquality"
}

fxm_pam_enable_pwhistory() {
  local p=/usr/share/pam-configs/cpkit-pwhistory
  pam_module_exists pam_pwhistory.so || { ui_err "pam_pwhistory.so is not installed"; return 1; }
  pam_txn_begin || return 1
  {
    printf 'Name: Password history (cpkit)\n'
    printf 'Default: yes\n'
    printf 'Priority: 1023\n'
    printf 'Password-Type: Primary\n'
    printf 'Password:\n'
    printf '\trequisite\t\t\tpam_pwhistory.so remember=%s use_authtok\n' "$PW_REMEMBER"
    printf 'Password-Initial:\n'
    printf '\trequisite\t\t\tpam_pwhistory.so remember=%s\n' "$PW_REMEMBER"
  } > "$p" || { pam_txn_abort; return 1; }
  chmod 644 "$p"
  if [ ! -e /etc/security/opasswd ]; then ( umask 077; : > /etc/security/opasswd ); fi
  chown root:root /etc/security/opasswd; chmod 600 /etc/security/opasswd
  DEBIAN_FRONTEND=noninteractive run pam-auth-update --package --enable cpkit-pwhistory
  if ! _pam_has common-password 'pam_pwhistory\.so'; then
    ui_err "pam-auth-update did not add pam_pwhistory (stack locally modified?). Not forcing it."
    pam_txn_abort; return 1
  fi
  pam_txn_finish "enabled pam_pwhistory (remember=$PW_REMEMBER)"
}

fxm_pam_enable_faillock() {
  local a=/usr/share/pam-configs/cpkit-faillock b=/usr/share/pam-configs/cpkit-faillock-notify tmp k v
  pam_module_exists pam_faillock.so || { ui_err "pam_faillock.so is not installed"; return 1; }
  ui_warn "Account lockout: $FAILLOCK_DENY wrong passwords within $((FAILLOCK_INTERVAL / 60)) minutes lock an account for $((FAILLOCK_UNLOCK / 60)) minutes."
  echo "  Root is never locked by this profile. Unlock a user with:  faillock --user NAME --reset"
  echo "  This is opt-in because a typo-prone session can lock your own account."
  ask_typed "  Type exactly: ENABLE LOCKOUT" "ENABLE LOCKOUT" || { ui_info "lockout not enabled"; return 1; }
  pam_txn_begin || return 1
  {
    printf 'Name: Enable pam_faillock to deny access (cpkit)\n'
    printf 'Default: yes\n'
    printf 'Priority: 0\n'
    printf 'Auth-Type: Primary\n'
    printf 'Auth:\n'
    printf '\t[default=die]\t\t\tpam_faillock.so authfail\n'
  } > "$a" || { pam_txn_abort; return 1; }
  {
    printf 'Name: Notify of failed login attempts and reset count upon success (cpkit)\n'
    printf 'Default: yes\n'
    printf 'Priority: 1024\n'
    printf 'Auth-Type: Primary\n'
    printf 'Auth:\n'
    printf '\trequisite\t\t\tpam_faillock.so preauth\n'
    printf 'Account-Type: Primary\n'
    printf 'Account:\n'
    printf '\trequired\t\t\tpam_faillock.so\n'
  } > "$b" || { pam_txn_abort; return 1; }
  chmod 644 "$a" "$b"
  [ -e /etc/security/faillock.conf ] || : > /etc/security/faillock.conf
  for k in deny fail_interval unlock_time; do
    case "$k" in deny) v=$FAILLOCK_DENY ;; fail_interval) v=$FAILLOCK_INTERVAL ;; *) v=$FAILLOCK_UNLOCK ;; esac
    tmp=$(mk_tmp) || { pam_txn_abort; return 1; }
    kv_edit /etc/security/faillock.conf "$tmp" eqsp "$k" "$v" && cat -- "$tmp" > /etc/security/faillock.conf
    rm -f -- "$tmp"
  done
  if grep -qE '^[[:space:]]*even_deny_root' /etc/security/faillock.conf; then
    ui_warn "faillock.conf has even_deny_root set: ROOT can be locked out. Consider removing that line."
  fi
  DEBIAN_FRONTEND=noninteractive run pam-auth-update --package --enable cpkit-faillock cpkit-faillock-notify
  if ! _pam_has common-auth 'pam_faillock\.so[[:space:]]+preauth' || ! _pam_has common-auth 'pam_faillock\.so[[:space:]]+authfail' \
     || ! _pam_has common-account 'pam_faillock\.so'; then
    ui_err "pam-auth-update did not produce the expected faillock lines (stack locally modified?). Not forcing it."
    pam_txn_abort; return 1
  fi
  pam_txn_finish "enabled pam_faillock (deny=$FAILLOCK_DENY fail_interval=$FAILLOCK_INTERVAL unlock_time=$FAILLOCK_UNLOCK)"
}

# pam_remove_renumber IN OUT LINENO: remove one line of a PAM file and decrement
# every earlier numeric jump ([success=N ...], [default=N ...]) of the same
# management group that spans the removed line, so jumps still land where they
# did. Exit 2 (no output trusted) when the file uses @include or continuation
# lines, where jump counting cannot be done safely from this file alone.
pam_remove_renumber() {
  awk -v n="$3" '
    function typ(s,   t) { t = s; sub(/^[ \t-]+/, "", t); sub(/[ \t].*$/, "", t); return tolower(t) }
    { L[NR] = $0 }
    /^[ \t]*@include/ || /\\[ \t]*$/ { bad = 1 }
    END {
      if (bad) exit 2
      act = 0
      for (i = 1; i <= NR; i++) {
        if (L[i] ~ /^[ \t]*(#|$)/) continue
        idx[i] = ++act; ty[i] = typ(L[i])
      }
      if (!(n in idx)) { for (i = 1; i <= NR; i++) if (i != n) print L[i]; exit 0 }
      r = idx[n]; rt = ty[n]
      for (i = 1; i < n; i++) {
        if (!(i in idx) || ty[i] != rt) continue
        line = L[i]; out = ""
        # rewrite each value=N inside the [...] control
        if (match(line, /\[[^]]*\]/)) {
          pre = substr(line, 1, RSTART - 1); ctl = substr(line, RSTART, RLENGTH); post = substr(line, RSTART + RLENGTH)
          new = ""
          while (match(ctl, /=[0-9]+/)) {
            j = substr(ctl, RSTART + 1, RLENGTH - 1) + 0
            # count only same-type active lines between i and the target
            span = 0; k = i
            for (c = 0; c < j && k < NR; ) { k++; if ((k in idx) && ty[k] == rt) { c++; if (k == n) span = 1 } }
            if (span) j--
            # a jump of 0 is not valid PAM syntax; "ok" continues with the next line
            new = new substr(ctl, 1, RSTART) (j > 0 ? j : "ok")
            ctl = substr(ctl, RSTART + RLENGTH)
          }
          L[i] = pre new ctl post
        }
      }
      for (i = 1; i <= NR; i++) if (i != n) print L[i]
    }' "$1" > "$2"
}

fxm_pam_remove_line() {
  local file=$1 tmp rc
  case "$file" in /etc/pam.d/*) ;; *) ui_err "not a PAM file: $file"; return 1 ;; esac
  [ -f "$file" ] || return 3
  line_locate "$file" "$2" "$3" || return 3
  pam_txn_begin || return 1
  tmp=$(mk_tmp) || { pam_txn_abort; return 1; }
  pam_remove_renumber "$file" "$tmp" "$LL_N"; rc=$?
  if [ "$rc" -eq 2 ]; then
    ui_warn "$file uses @include or continuation lines: removing the line without adjusting jump counts; the lint and your login test decide"
    line_edit "$file" "$tmp" "$LL_N" remove; rc=$?
  fi
  if [ "$rc" -ne 0 ] || ! cat -- "$tmp" > "$file"; then
    rm -f -- "$tmp"; pam_txn_abort; return 1
  fi
  rm -f -- "$tmp"
  pam_txn_finish "removed PAM line $LL_N from $file"
}
