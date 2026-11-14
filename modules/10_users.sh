# shellcheck shell=bash
# 10_users.sh - accounts, groups, passwords, sudoers, polkit, and the
# interactive account auditor.
#
# Account classes:
#   admin / user   listed in the CONFIRMED README configuration
#   system         OS or package account in the system UID range, no interactive signs
#   suspicious     second UID 0, odd or hidden name, system-range account that can log in
#   unlisted       human-range account not in the confirmed lists (a decision for you)
#   unknown        human-range account while the configuration is not confirmed
# UID >= 1000 alone never produces a deletion proposal.

declare -gA U_UID=() U_GID=() U_HOME=() U_SHELL=() U_PWF=() U_PW=() U_MAX=() U_MIN=() U_WARN=() U_CLASS=()
U_NAMES=()
UID_MIN=1000
UID_MAX=60000
U_NAME_RE='^[a-z_][a-z0-9_-]*[$]?$'
U_FULLSUDO_RE='ALL=\(ALL(:ALL)?\) ALL$'
GM_EXPLICIT=()
GM_PRIMARY=()

mod_users_applicable() { return 0; }

mod_users_types() {
  deftype users.uid0_dup            malicious  2 high users fxm_user_delete        partial "Second UID 0 account: give it a normal UID, then delete it (typed confirmation; home archived first)"
  deftype users.odd_name            suspicious 2 high users fxm_user_delete        partial "Account with a hidden or malformed name: delete it (typed confirmation)"
  deftype users.unlisted            policy     2 high users fxm_user_delete        partial "Account not in the README lists: delete it (typed confirmation; home archived first)"
  deftype users.missing             policy     2 low  users fxm_user_create        manual  "Create the README-listed account with adduser and set its password"
  deftype users.admin_unauthorized  policy     2 med  users fx_group_del           auto    "Remove the non-administrator from the administrative group"
  deftype users.admin_missing_sudo  policy     3 low  users fx_group_add           auto    "Add the README administrator to the sudo group"
  deftype users.priv_group          suspicious 2 med  users fx_group_del           auto    "Remove the member from a root-equivalent group"
  deftype users.primary_priv_group  suspicious 4 med  users fxm_user_primary_group auto    "Primary group is privileged: move the account to its own group"
  deftype users.group_task          policy     3 low  users fxm_group_task         partial "README task: create the group if needed and add the user"
  deftype users.empty_password      policy     4 med  users fxm_user_lock          auto    "Account has an empty password: lock it (or set a password for an authorized user)"
  deftype users.passwd_field        suspicious 4 med  none  none                   none    "Password stored in /etc/passwd instead of /etc/shadow: fix by hand with pwconv"
  deftype users.weak_hash           policy     4 med  users fxm_user_passwd        partial "Password uses a weak hash (DES/MD5): set a new password"
  deftype users.shared_hash         suspicious 4 med  users fxm_user_passwd        partial "Several accounts share one password hash: set a new password"
  deftype users.service_shell       policy     2 med  none  fxm_user_shell         auto    "Service account has a login shell: set it to /usr/sbin/nologin"
  deftype users.system_password     suspicious 4 med  none  fxm_user_lock          auto    "System account has a usable password: lock it"
  deftype users.aging               policy     4 low  users fxm_users_aging_all    auto    "Apply password aging (max/min/warn) to the authorized accounts that lack it"
  deftype users.home_perms          policy     4 low  users fx_chmod               auto    "Home directory is writable by group/other: remove that write access"
  deftype users.dup_uid             suspicious 4 low  none  none                   none    "Two accounts share a non-zero UID: decide by hand which is legitimate"
  deftype users.password_rotation   policy     2 med  users fxm_passwords_rotate   partial "Set new passwords for authorized users other than you (unique random or typed; never shared or logged)"
  deftype sudo.nopasswd             suspicious 2 med  users fxm_sudoers_remove     auto    "Remove the NOPASSWD sudoers line (validated with visudo)"
  deftype sudo.custom_rule          suspicious 2 med  users fxm_sudoers_remove     auto    "Remove the non-default sudoers rule (validated with visudo)"
  deftype sudo.defaults_weak        suspicious 4 med  users fxm_sudoers_remove     auto    "Remove the sudoers Defaults line that weakens authentication"
  deftype sudo.file_perms           policy     4 low  none  fx_chmod               auto    "Set sudoers file to 0440 root:root"
  deftype sudo.multiline            suspicious 4 med  none  none                   none    "Multi-line sudoers rule: review and edit with visudo by hand"
  deftype polkit.custom_rule        suspicious 2 med  users fx_quarantine          auto    "Quarantine the non-packaged polkit rule file"
}

_shell_login() {
  case "$1" in
    ""|*/bash|*/sh|*/dash|*/zsh|*/ksh|*/csh|*/tcsh|*/fish|*/rbash) return 0 ;;
  esac
  return 1
}

# _pw_state HASH -> PWS: empty | none | locked | set
_pw_state() {
  case "$1" in
    "") PWS=empty ;;
    '!'|'*'|'!!'|'!*') PWS=none ;;
    '!'*) PWS=locked ;;
    '*'*) PWS=none ;;
    *) PWS=set ;;
  esac
}

_u_class() {
  local n=$1 uid=$2
  if is_admin "$n"; then UC=admin; return; fi
  if in_list "$n" "${CFG_USERS[@]}"; then UC=user; return; fi
  if [ "$n" = "root" ]; then UC=system; return; fi
  if [ "$uid" = "0" ]; then UC=suspicious; return; fi
  if ! [[ $n =~ $U_NAME_RE ]]; then UC=suspicious; return; fi
  if [ "$uid" -lt "$UID_MIN" ] || [ "$uid" -gt "$UID_MAX" ]; then
    _pw_state "${U_PW[$n]-*}"
    if _shell_login "${U_SHELL[$n]}" && { [ "$PWS" = "set" ] || [ "$PWS" = "empty" ]; }; then UC=suspicious; else UC=system; fi
    return
  fi
  if gate_ok users; then UC=unlisted; else UC=unknown; fi
}

_users_load() {
  local n p u g c h s last min max warn rest v
  U_NAMES=()
  U_UID=(); U_GID=(); U_HOME=(); U_SHELL=(); U_PWF=(); U_PW=(); U_MAX=(); U_MIN=(); U_WARN=(); U_CLASS=()
  v=$(awk '$1 == "UID_MIN" { print $2 }' /etc/login.defs 2>/dev/null); [[ $v =~ ^[0-9]+$ ]] && UID_MIN=$v
  v=$(awk '$1 == "UID_MAX" { print $2 }' /etc/login.defs 2>/dev/null); [[ $v =~ ^[0-9]+$ ]] && UID_MAX=$v
  while IFS=: read -r n p u g c h s; do
    [ -n "$n" ] || continue
    [[ $u =~ ^[0-9]+$ ]] || continue
    U_NAMES+=("$n"); U_UID[$n]=$u; U_GID[$n]=$g; U_HOME[$n]=$h; U_SHELL[$n]=$s; U_PWF[$n]=$p
  done < /etc/passwd
  if [ -r /etc/shadow ]; then
    while IFS=: read -r n p last min max warn rest; do
      [ -n "$n" ] || continue
      U_PW[$n]=$p; U_MIN[$n]=$min; U_MAX[$n]=$max; U_WARN[$n]=$warn
    done < /etc/shadow
  fi
  for n in "${U_NAMES[@]}"; do
    _u_class "$n" "${U_UID[$n]}"
    U_CLASS[$n]=$UC
  done
}

# _group_members GROUP -> GM_EXPLICIT (listed members), GM_PRIMARY (accounts whose primary group it is)
_group_members() {
  local g=$1 gid mem n
  GM_EXPLICIT=(); GM_PRIMARY=()
  gid=$(awk -F: -v g="$g" '$1 == g { print $3; exit }' /etc/group)
  [ -n "$gid" ] || return 1
  mem=$(awk -F: -v g="$g" '$1 == g { print $4; exit }' /etc/group)
  if [ -n "$mem" ]; then IFS=, read -r -a GM_EXPLICIT <<< "$mem"; fi
  for n in "${U_NAMES[@]}"; do
    if [ "${U_GID[$n]}" = "$gid" ]; then GM_PRIMARY+=("$n"); fi
  done
  return 0
}

_user_keys_count() {
  local h=${U_HOME[$1]} c=0 f
  for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    if [ -r "$f" ]; then c=$((c + $(grep -cvE '^[[:space:]]*(#|$)' "$f"))); fi
  done
  printf '%s' "$c"
}

_user_evidence() {
  local n=$1
  _pw_state "${U_PW[$n]-*}"
  printf 'account:   %s (uid %s, gid %s, class %s)\n' "$n" "${U_UID[$n]}" "${U_GID[$n]}" "${U_CLASS[$n]}"
  printf 'groups:    %s\n' "$(id -nG "$n" 2>/dev/null)"
  printf 'shell:     %s    home: %s\n' "${U_SHELL[$n]:-(empty)}" "${U_HOME[$n]}"
  printf 'password:  %s    aging max/min/warn: %s/%s/%s\n' "$PWS" "${U_MAX[$n]:--}" "${U_MIN[$n]:--}" "${U_WARN[$n]:--}"
  printf 'last login: %s\n' "$(lastlog -u "$n" 2>/dev/null | tail -n 1 | sed -E 's/^[^ ]+ +//')"
  printf 'ssh keys:  %s    crontab: %s    processes: %s\n' "$(_user_keys_count "$n")" \
    "$([ -e "/var/spool/cron/crontabs/$n" ] && echo yes || echo no)" "$(pgrep -c -U "${U_UID[$n]}" 2>/dev/null)"
  printf 'sudo:      %s\n' "$(sudo -l -U "$n" 2>/dev/null | grep -E '^\s+\(' | tr -s ' ' | tr '\n' ';' | cut -c1-200)"
}

mod_users_detect() {
  local n uid cls g m pair u grp have_cfg=0 h key list mode aging_list="" names
  local -A hash_users=() uid_users=()
  _users_load
  if gate_ok users; then have_cfg=1; fi
  if [ "$have_cfg" = "0" ]; then
    inv users "README account lists are not confirmed: unlisted-account, admin-group, password and sudoers findings are suppressed"
  fi

  for n in "${U_NAMES[@]}"; do
    uid=${U_UID[$n]}; cls=${U_CLASS[$n]}
    _pw_state "${U_PW[$n]-*}"
    uid_users[$uid]="${uid_users[$uid]:-} $n"

    if [ "$uid" = "0" ] && [ "$n" != "root" ]; then
      emit users.uid0_dup "$n" "Extra UID 0 account: $n" "$(_user_evidence "$n")" "$n"
    elif ! [[ $n =~ $U_NAME_RE ]]; then
      emit users.odd_name "$n" "Account with unusual name: '$n'" "$(_user_evidence "$n")" "$n"
    elif [ "$cls" = "unlisted" ]; then
      emit users.unlisted "$n" "Account '$n' is not in the README lists" "$(_user_evidence "$n")" "$n"
    fi

    # password field in /etc/passwd
    case "${U_PWF[$n]}" in
      x|'*'|'!') ;;
      "") emit users.passwd_field "$n" "'$n' has an EMPTY password field in /etc/passwd" "$(grep -n "^$n:" /etc/passwd 2>/dev/null | head -n 1)" ;;
      *) emit users.passwd_field "$n" "'$n' has a password hash stored in /etc/passwd" "account $n: password field is not 'x'" ;;
    esac

    if [ "$PWS" = "empty" ]; then
      if [ "$cls" = "admin" ] || [ "$cls" = "user" ]; then
        if [ "$n" != "$CFG_YOU" ]; then
          EMIT_FIXER=fxm_user_passwd EMIT_UNDO=partial emit users.empty_password "$n" "Authorized account '$n' has an empty password" "$(_user_evidence "$n")" "$n"
        fi
      else
        emit users.empty_password "$n" "Account '$n' has an empty password" "$(_user_evidence "$n")" "$n"
      fi
    fi

    if [ "$PWS" = "set" ]; then
      h=${U_PW[$n]}
      hash_users[$h]="${hash_users[$h]:-} $n"
      case "$h" in
        '$y$'*|'$6$'*|'$5$'*|'$2'*|'$7$'*|'$gy$'*) ;;
        *) if [ "$n" != "$CFG_YOU" ] && [ "$n" != "root" ]; then
             emit users.weak_hash "$n" "'$n' password uses a weak hash type" "hash prefix: $(printf '%s' "$h" | cut -c1-4)..." "$n"
           fi ;;
      esac
    fi

    if [ "$uid" != "0" ] && { [ "$uid" -lt "$UID_MIN" ] || [ "$uid" -gt "$UID_MAX" ]; } && [ "$cls" != "admin" ] && [ "$cls" != "user" ]; then
      if _shell_login "${U_SHELL[$n]}"; then
        if [ "$n" = "postgres" ]; then
          EMIT_RISK=high emit users.service_shell "$n" "Service account '$n' has a login shell (Debian gives postgres one by default)" "$(_user_evidence "$n")" "$n" /usr/sbin/nologin
        else
          emit users.service_shell "$n" "Service account '$n' has login shell ${U_SHELL[$n]:-(empty)}" "$(_user_evidence "$n")" "$n" /usr/sbin/nologin
        fi
      fi
      if [ "$PWS" = "set" ]; then
        emit users.system_password "$n" "System account '$n' has a usable password" "$(_user_evidence "$n")" "$n"
      fi
    fi

    if [ "${U_GID[$n]}" = "0" ] && [ "$n" != "root" ] && [ "$uid" != "0" ]; then
      emit users.primary_priv_group "gid0|$n" "'$n' has primary group root (gid 0)" "$(_user_evidence "$n")" "$n"
    fi

    if [ "$cls" = "admin" ] || [ "$cls" = "user" ]; then
      if ! [[ ${U_MAX[$n]:-} =~ ^[0-9]+$ ]] || [ "${U_MAX[$n]}" -gt "$PW_MAX_DAYS" ] \
         || ! [[ ${U_MIN[$n]:-} =~ ^[0-9]+$ ]] || [ "${U_MIN[$n]}" -lt 1 ]; then
        aging_list+="$n(max=${U_MAX[$n]:--},min=${U_MIN[$n]:--}) "
      fi
      h=${U_HOME[$n]}
      if [ -d "$h" ]; then
        mode=$(stat -c '%a' -- "$h" 2>/dev/null)
        case "$mode" in
          *[2367]|*[2367]?) emit users.home_perms "$h" "Home of '$n' is writable by group/other (mode $mode)" "$(ls -ld -- "$h")" "$h" "go-w" ;;
        esac
      fi
    fi
  done

  for uid in "${!uid_users[@]}"; do
    names=${uid_users[$uid]# }
    if [ "$uid" != "0" ] && [[ $names == *" "* ]]; then
      emit users.dup_uid "$uid" "UID $uid is shared by: $names" "accounts with uid $uid: $names"
    fi
  done
  for h in "${!hash_users[@]}"; do
    names=${hash_users[$h]# }
    if [[ $names == *" "* ]]; then
      for n in $names; do
        [ "$n" = "$CFG_YOU" ] && continue
        emit users.shared_hash "$n" "'$n' shares an identical password hash with other accounts" "same hash: $names" "$n"
      done
    fi
  done

  if [ "$have_cfg" = "1" ]; then
    for u in "${CFG_ADMINS[@]}" "${CFG_USERS[@]}"; do
      if [ -z "${U_UID[$u]:-}" ]; then
        emit users.missing "$u" "README-listed account '$u' does not exist" "not found in /etc/passwd" "$u"
      fi
    done
    for g in sudo adm wheel admin; do
      _group_members "$g" || continue
      for m in "${GM_EXPLICIT[@]}"; do
        [ -n "$m" ] || continue
        [ "$m" = "root" ] && continue
        if [ "$g" = "adm" ] && [ "${U_CLASS[$m]:-}" = "system" ]; then continue; fi
        if ! is_admin "$m"; then
          case "$g" in
            sudo|adm) emit users.admin_unauthorized "$g|$m" "'$m' is in group $g but is not a README administrator" "$(getent group "$g")" "$m" "$g" ;;
            *) EMIT_TIER=4 emit users.admin_unauthorized "$g|$m" "'$m' is in group $g but is not a README administrator" "$(getent group "$g")" "$m" "$g" ;;
          esac
        fi
      done
      for m in "${GM_PRIMARY[@]}"; do
        [ "$m" = "root" ] && continue
        emit users.primary_priv_group "$g|$m" "'$m' has $g as its PRIMARY group" "$(_user_evidence "$m")" "$m"
      done
    done
    for u in "${CFG_ADMINS[@]}"; do
      [ -n "${U_UID[$u]:-}" ] || continue
      if ! id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -Fxq sudo; then
        emit users.admin_missing_sudo "$u" "README administrator '$u' is not in the sudo group" "groups: $(id -nG "$u" 2>/dev/null)" "$u" sudo
      fi
    done
    for g in root shadow disk kmem docker lxd libvirt; do
      _group_members "$g" || continue
      for m in "${GM_EXPLICIT[@]}"; do
        [ -n "$m" ] || continue
        [ "$m" = "root" ] && continue
        case "$g" in
          docker|lxd|libvirt)
            if is_admin "$m"; then
              EMIT_CLASS=policy emit users.priv_group "$g|$m" "Administrator '$m' is in the root-equivalent group $g (check the README)" "$(getent group "$g")" "$m" "$g"
            else
              emit users.priv_group "$g|$m" "'$m' is in the root-equivalent group $g" "$(getent group "$g")" "$m" "$g"
            fi ;;
          *) EMIT_TIER=4 emit users.priv_group "$g|$m" "'$m' is a member of the privileged group $g" "$(getent group "$g")" "$m" "$g" ;;
        esac
      done
    done
    for pair in "${CFG_GROUP_ADDS[@]}"; do
      u=${pair%%:*}; grp=${pair##*:}
      if ! getent group "$grp" >/dev/null || ! id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -Fxq -- "$grp"; then
        emit users.group_task "$pair" "README task: '$u' should be in group '$grp'" "group: $(getent group "$grp" || echo missing)   user groups: $(id -nG "$u" 2>/dev/null || echo 'no such user')" "$u" "$grp"
      fi
    done
    if [ -n "$aging_list" ]; then
      emit users.aging all "Authorized accounts without password aging ($PW_MAX_DAYS/$PW_MIN_DAYS/$PW_WARN_DAYS)" "$aging_list"
    fi
    list=""
    for u in "${CFG_ADMINS[@]}" "${CFG_USERS[@]}"; do
      # accounts whose password this toolkit already changed are not offered again
      if grep -Fxq -- "$u" "$CPKIT_STATE/conf/rotated-users" 2>/dev/null; then continue; fi
      if [ "$u" != "$CFG_YOU" ] && [ -n "${U_UID[$u]:-}" ]; then list+="$u "; fi
    done
    if [ -n "$list" ]; then
      emit users.password_rotation all "Authorized users may still have their original (README-published or weak) passwords" \
        "Password strength cannot be read from a hash. Accounts that would be offered a new password: $list
Not included: $CFG_YOU (you)."
    fi
    _sudoers_scan
    _polkit_scan
  fi
  inv users "accounts: $(printf '%s ' "${U_NAMES[@]}" | wc -w | tr -d ' ') total; classes: $(for n in "${U_NAMES[@]}"; do printf '%s\n' "${U_CLASS[$n]}"; done | sort | uniq -c | tr '\n' ' ')"
}

_sudoers_scan() {
  local f n line body norm active base grantee mode who weak_re alias_re
  weak_re='(!authenticate|!env_reset|visiblepw|!use_pty|timestamp_timeout=-|timestamp_timeout=[0-9]{3,}|env_keep.*(LD_|PYTHON|PERL|RUBY|BASH_ENV)|!tty_tickets|rootpw|targetpw|runaspw|!secure_path|secure_path=.*(/tmp|/home|/\.|:\.|::))'
  alias_re='^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|Cmd_Alias) '
  while IFS= read -r f; do
    [ -r "$f" ] || continue
    base=${f##*/}
    active=1
    if [ "$f" != "/etc/sudoers" ]; then
      case "$base" in *.*|*~) active=0 ;; esac
    fi
    mode=$(stat -c '%a %U %G' -- "$f")
    if [ "$mode" != "440 root root" ]; then
      emit sudo.file_perms "$f" "sudoers file $f has mode/owner '$mode' (expected 440 root root)" "$(ls -l -- "$f")" "$f" 440 root root
    fi
    if [ "$active" = "0" ]; then
      inv users "sudoers.d file ignored by sudo because of its name: $f"
      continue
    fi
    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      norm=$(printf '%s' "$body" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
      [ -n "$norm" ] || continue
      case "$norm" in
        '#includedir /etc/sudoers.d'|'@includedir /etc/sudoers.d') continue ;;
        '#include '*|'#includedir '*|'@include '*|'@includedir '*)
          emit_line sudo.custom_rule "sudoers includes an extra location: $norm" "$f" "$n" "$body"
          continue ;;
        '#'[0-9]*' '*) ;;   # "#1001 ALL=..." is an active rule for a numeric UID, not a comment
        '#'*) continue ;;
      esac
      if [[ $norm == *\\ ]]; then
        emit sudo.multiline "$f|$n" "Multi-line sudoers rule in $f (line $n)" "$f:$n: $body"
        continue
      fi
      case "$norm" in
        'Defaults env_reset'|'Defaults mail_badpass'|'Defaults use_pty') continue ;;
        'Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"') continue ;;
        'root ALL=(ALL:ALL) ALL'|'%sudo ALL=(ALL:ALL) ALL') continue ;;
      esac
      who=""
      if [ "$base" = "README" ]; then who=" (active rule hidden in a file named README)"; fi
      if [[ $norm == *NOPASSWD* ]]; then
        emit_line sudo.nopasswd "NOPASSWD sudo rule in $f$who: $norm" "$f" "$n" "$body"
      elif [[ $norm == Defaults* ]]; then
        if printf '%s' "$norm" | grep -Eq "$weak_re"; then
          emit_line sudo.defaults_weak "Weak sudoers Defaults in $f: $norm" "$f" "$n" "$body"
        else
          inv users "non-default sudoers Defaults (not flagged): $f:$n: $norm"
        fi
      elif [[ $norm =~ $alias_re ]]; then
        EMIT_TIER=4 emit_line sudo.custom_rule "sudoers alias definition in $f$who: $norm" "$f" "$n" "$body"
      else
        grantee=${norm%% *}
        if is_admin "$grantee" && [[ $norm =~ $U_FULLSUDO_RE ]]; then
          EMIT_CLASS=policy EMIT_TIER=4 emit_line sudo.custom_rule "Redundant per-user sudo rule for administrator $grantee in $f$who" "$f" "$n" "$body"
        else
          emit_line sudo.custom_rule "Non-default sudo rule in $f$who: $norm" "$f" "$n" "$body"
        fi
      fi
    done < <(grep -n '' -- "$f")
  done < <(printf '%s\n' /etc/sudoers; find /etc/sudoers.d -maxdepth 1 -type f 2>/dev/null | sort)
}

_polkit_scan() {
  local f
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    if is_owned "$f"; then continue; fi
    if grep -q 'polkit\.Result\.YES\|ResultAny=yes\|ResultActive=yes' "$f" 2>/dev/null; then
      EMIT_CLASS=malicious emit polkit.custom_rule "$f" "Non-packaged polkit rule grants access without authentication: $f" "$(sed -n '1,25p' "$f")" "$f"
    else
      emit polkit.custom_rule "$f" "Non-packaged polkit rule file: $f" "$(sed -n '1,25p' "$f")" "$f"
    fi
  done < <(find /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d /etc/polkit-1/localauthority /var/lib/polkit-1/localauthority \
             -type f \( -name '*.rules' -o -name '*.pkla' \) 2>/dev/null)
}

# ------------------------------ fixers ---------------------------------------

_shadow_save() {   # NAME -> SHS (file holding the account's current shadow line)
  [ -n "$BK_DIR" ] || bk_init || return 1
  BK_SEQ=$((BK_SEQ + 1))
  SHS="$BK_DIR/shadow.$BK_SEQ"
  awk -F: -v n="$1" '$1 == n' /etc/shadow > "$SHS" && [ -s "$SHS" ]
}

fxm_user_lock() {
  local n=$1
  fx_begin || return $?
  id "$n" >/dev/null 2>&1 || return 3
  if [ "$n" = "root" ] || [ "$n" = "$CFG_YOU" ] || [ "$n" = "${SUDO_USER:-}" ]; then
    ui_err "refusing to lock $n"; return 1
  fi
  run usermod -L "$n" || return 1
  jr_add "locked password of $n" user_unlock "$n"
}

fxm_user_shell() {
  local n=$1 sh=${2:-/usr/sbin/nologin} old
  fx_begin || return $?
  id "$n" >/dev/null 2>&1 || return 3
  if [ "$n" = "root" ] || [ "$n" = "$CFG_YOU" ] || [ "$n" = "${SUDO_USER:-}" ]; then ui_err "refusing to change the shell of $n"; return 1; fi
  old=$(getent passwd "$n" | cut -d: -f7)
  [ "$old" = "$sh" ] && return 0
  run usermod -s "$sh" "$n" || return 1
  jr_add "shell of $n: $old -> $sh" user_shell "$n" "${old:-/bin/sh}"
}

fxm_user_primary_group() {
  local n=$1 old
  fx_begin || return $?
  id "$n" >/dev/null 2>&1 || return 3
  old=$(id -g "$n")
  if ! getent group "$n" >/dev/null; then
    run groupadd "$n" || return 1
    jr_add "created group $n" manual "to undo: groupdel $n"
  fi
  run usermod -g "$n" "$n" || return 1
  jr_add "primary group of $n: $old -> $n" user_gid "$n" "$old"
}

fxm_users_aging_all() {
  local n max min warn c=0
  fx_begin || return $?
  _users_load
  for n in "${CFG_ADMINS[@]}" "${CFG_USERS[@]}"; do
    [ -n "${U_UID[$n]:-}" ] || continue
    max=${U_MAX[$n]:-}; min=${U_MIN[$n]:-}; warn=${U_WARN[$n]:-}
    if [[ $max =~ ^[0-9]+$ ]] && [ "$max" -le "$PW_MAX_DAYS" ] && [[ $min =~ ^[0-9]+$ ]] && [ "$min" -ge 1 ]; then continue; fi
    if run chage -M "$PW_MAX_DAYS" -m "$PW_MIN_DAYS" -W "$PW_WARN_DAYS" "$n"; then
      jr_add "password aging for $n" user_chage "$n" "${max:-99999}" "${min:-0}" "${warn:-7}"
      c=$((c + 1))
    fi
  done
  ui_info "aging applied to $c account(s)"
  return 0
}

fxm_group_task() {
  local u=$1 g=$2
  fx_begin || return $?
  if ! getent group "$g" >/dev/null; then
    run groupadd "$g" || return 1
    jr_add "created group $g" manual "to undo: groupdel $g"
  fi
  fx_group_add "$u" "$g"
}

_gen_password() {
  local p="" sym
  while :; do
    p=$(LC_ALL=C tr -dc 'A-HJ-NP-Za-km-z2-9' < /dev/urandom | head -c 18)
    [[ $p =~ [A-Z] ]] && [[ $p =~ [a-z] ]] && [[ $p =~ [0-9] ]] && break
  done
  sym=$(LC_ALL=C tr -dc '!@#%+=' < /dev/urandom | head -c 2)
  GENPW="$p$sym"
}

# _pw_apply NAME PASSWORD: set it via chpasswd on stdin; old hash saved for rollback
_pw_apply() {
  local n=$1
  _shadow_save "$n" || { ui_err "could not save the current hash of $n; password not changed"; return 1; }
  if ! printf '%s:%s\n' "$n" "$2" | chpasswd; then ui_err "chpasswd failed for $n"; return 1; fi
  logf RUN "password changed for $n (value not logged)"
  printf '%s\n' "$n" >> "$CPKIT_STATE/conf/rotated-users"
  jr_add "password changed for $n" user_hash "$n" "$SHS"
}

fxm_user_passwd() {
  local n=$1 p1 p2 store="$CPKIT_STATE/conf/generated-passwords.txt"
  fx_begin || return $?
  id "$n" >/dev/null 2>&1 || return 3
  if [ "$n" = "$CFG_YOU" ] || [ "$n" = "${SUDO_USER:-}" ]; then
    ui_err "not changing the password of your own account ($n); do that yourself if the README asks"; return 1
  fi
  ask_key "  Password for $n: [t]ype one  [g]enerate a unique random one  [s]kip:" "tgs" || return 1
  case "$REPLY_KEY" in
    t)
      ask_secret "  New password for $n:" || return 1; p1=$REPLY_SECRET
      ask_secret "  Again:" || return 1; p2=$REPLY_SECRET
      REPLY_SECRET=""
      if [ -z "$p1" ] || [ "$p1" != "$p2" ]; then ui_err "passwords empty or different; not changed"; return 1; fi
      if [ "${#p1}" -lt "$PW_MINLEN" ]; then ui_err "shorter than $PW_MINLEN characters; not changed"; return 1; fi
      _pw_apply "$n" "$p1"; local rc=$?; p1=""; p2=""
      return "$rc" ;;
    g)
      _gen_password
      _pw_apply "$n" "$GENPW" || { GENPW=""; return 1; }
      ( umask 077; printf '%s\t%s\n' "$n" "$GENPW" >> "$store" )
      GENPW=""
      ui_info "the generated password is in the root-only file $store (it is not shown or logged)"
      return 0 ;;
    *) return 1 ;;
  esac
}

fxm_passwords_rotate() {
  local u c=0 store="$CPKIT_STATE/conf/generated-passwords.txt" targets=()
  fx_begin || return $?
  for u in "${CFG_ADMINS[@]}" "${CFG_USERS[@]}"; do
    if grep -Fxq -- "$u" "$CPKIT_STATE/conf/rotated-users" 2>/dev/null; then continue; fi
    if [ "$u" != "$CFG_YOU" ] && [ "$u" != "${SUDO_USER:-}" ] && id "$u" >/dev/null 2>&1; then targets+=("$u"); fi
  done
  [ "${#targets[@]}" -gt 0 ] || return 3
  echo "  Accounts: ${targets[*]}"
  ask_key "  [g] unique random password for each (saved to a root-only file)  [t] type one per account  [s] skip:" "gts" || return 1
  case "$REPLY_KEY" in
    g)
      for u in "${targets[@]}"; do
        _gen_password
        if _pw_apply "$u" "$GENPW"; then ( umask 077; printf '%s\t%s\n' "$u" "$GENPW" >> "$store" ); c=$((c + 1)); fi
        GENPW=""
      done
      ui_info "$c password(s) changed; values are only in $store (root-only). Remove that file when done." ;;
    t)
      for u in "${targets[@]}"; do
        REPLY_KEY=t
        ask_yn "  Set a password for $u?" y || continue
        fxm_user_passwd "$u" && c=$((c + 1))
      done ;;
    *) return 1 ;;
  esac
  [ "$c" -gt 0 ]
}

fxm_user_create() {
  local n=$1
  fx_begin || return $?
  if id "$n" >/dev/null 2>&1; then return 3; fi
  [[ $n =~ ^[a-z_][a-z0-9_-]*$ ]] || { ui_err "bad account name: $n"; return 1; }
  if have adduser; then
    run adduser --disabled-password --gecos "" "$n" || return 1
  else
    run useradd -m -s /bin/bash "$n" || return 1
  fi
  jr_add "created account $n" manual "to undo: userdel -r $n"
  if is_admin "$n"; then fx_group_add "$n" sudo; fi
  ui_info "account $n created with no usable password; set one now"
  fxm_user_passwd "$n" || ui_warn "$n has no password yet (it cannot log in until one is set)"
  return 0
}

# _home_safe NAME HOME: is it safe to archive/remove this home directory with the account?
_home_safe() {
  local n=$1 h=$2 real cnt
  [ -d "$h" ] && [ ! -L "$h" ] || return 1
  case "$h" in */../*|*/..|*/.|*/./*) return 1 ;; esac
  real=$(readlink -f -- "$h") || return 1
  case "$real" in
    /|/root|/home|/etc|/var|/usr|/bin|/sbin|/tmp|/opt|/srv|/boot|/dev|/proc|/sys|/run|/nonexistent|/var/*|/usr/*|/etc/*) return 1 ;;
  esac
  case "$real" in /*/*) ;; *) return 1 ;; esac
  cnt=$(awk -F: -v h="$h" '$6 == h' /etc/passwd | wc -l)
  [ "$cnt" -eq 1 ] || return 1
  [ "$(stat -c '%U' -- "$real" 2>/dev/null)" = "$n" ] || return 1
  return 0
}

# _uid0_reassign NAME: checked direct edit of /etc/passwd giving NAME a free non-zero UID.
# REQUIRES VM TESTING (see docs/LIMITATIONS.md).
_uid0_reassign() {
  local n=$1 new tmp before after
  new=$(awk -F: -v lo="$UID_MIN" -v hi="$UID_MAX" 'BEGIN { m = lo } $3 >= m && $3 <= hi { m = $3 + 1 } END { print m }' /etc/passwd)
  tmp=$(mk_tmp) || return 1
  awk -F: -v OFS=: -v n="$n" -v u="$new" '$1 == n && $3 == 0 { $3 = u; if ($4 == 0) $4 = 65534 } { print }' /etc/passwd > "$tmp"
  before=$(wc -l < /etc/passwd); after=$(wc -l < "$tmp")
  if [ "$before" != "$after" ]; then ui_err "passwd edit changed the line count; aborted"; rm -f -- "$tmp"; return 1; fi
  if [ "$(grep -c '^root:[^:]*:0:0:' "$tmp")" != "1" ]; then ui_err "root entry would be affected; aborted"; rm -f -- "$tmp"; return 1; fi
  if [ "$(diff /etc/passwd "$tmp" | grep -c '^[<>]')" != "2" ]; then ui_err "edit touched more than one line; aborted"; rm -f -- "$tmp"; return 1; fi
  if [ "$(awk -F: '$3 == 0' "$tmp" | wc -l)" -ge "$(awk -F: '$3 == 0' /etc/passwd | wc -l)" ]; then ui_err "UID 0 count did not drop; aborted"; rm -f -- "$tmp"; return 1; fi
  _fx_commit_file "$tmp" /etc/passwd "UID of $n changed from 0 to $new" || return 1
  ui_info "$n now has UID $new"
  return 0
}

fxm_user_delete() {
  local n=$1 uid home d remove_home=0 kb avail
  fx_begin || return $?
  gate_ok users || { ui_err "account deletion needs the confirmed README user lists"; return 1; }
  if ! getent passwd "$n" >/dev/null; then return 3; fi
  if [ "$n" = "root" ] || [ "$n" = "$CFG_YOU" ] || [ "$n" = "${SUDO_USER:-}" ] || is_authorized "$n"; then
    ui_err "refusing to delete $n (root, you, the invoking user, or a README-authorized account)"; return 1
  fi
  uid=$(getent passwd "$n" | cut -d: -f3)
  home=$(getent passwd "$n" | cut -d: -f6)
  _users_load
  echo
  _user_evidence "$n" | sed 's/^/    /'
  if [ "$uid" != "0" ] && [ "$uid" -lt "$UID_MIN" ]; then
    ui_warn "$n is in the SYSTEM uid range. Packages may depend on it."
  fi
  ask_typed "  To delete this account type its name exactly:" "$n" || { ui_info "not deleted"; return 1; }

  if [ "$uid" = "0" ]; then
    _uid0_reassign "$n" || return 1
    uid=$(getent passwd "$n" | cut -d: -f3)
  fi
  if pgrep -U "$uid" >/dev/null 2>&1; then
    ui_warn "$n has running processes:"
    ps -o pid=,tty=,args= -U "$uid" 2>/dev/null | head -n 15 | sed 's/^/      /'
    ask_yn "  End this user's sessions and processes?" n || { ui_info "not deleted"; return 1; }
    have loginctl && run loginctl terminate-user "$n" >/dev/null 2>&1
    run pkill -TERM -U "$uid" >/dev/null 2>&1
    sleep 3
    if pgrep -U "$uid" >/dev/null 2>&1; then
      ask_yn "  Processes remain. Force-kill them?" n || { ui_info "not deleted"; return 1; }
      run pkill -KILL -U "$uid" >/dev/null 2>&1
      sleep 1
    fi
  fi

  [ -n "$BK_DIR" ] || bk_init || return 1
  BK_SEQ=$((BK_SEQ + 1))
  d="$BK_DIR/users/$BK_SEQ"
  mkdir -p -- "$d" || return 1
  getent passwd "$n" > "$d/passwd.line"
  awk -F: -v n="$n" '$1 == n' /etc/shadow > "$d/shadow.line"
  id -nG "$n" 2>/dev/null | tr ' ' '\n' | grep -Fxv -- "$(id -gn "$n" 2>/dev/null)" > "$d/groups.txt"
  crontab -u "$n" -l > "$d/crontab.txt" 2>/dev/null
  [ -s "$d/passwd.line" ] || { ui_err "could not save the account record; not deleted"; return 1; }

  if _home_safe "$n" "$home"; then
    kb=$(du -sk -- "$home" 2>/dev/null | cut -f1)
    avail=$(df -k --output=avail "$CPKIT_STATE" 2>/dev/null | tail -n 1 | tr -d ' ')
    if ask_yn "  Remove the home directory $home (${kb:-?} KB) after archiving it?" y; then
      if [ -n "$kb" ] && [ -n "$avail" ] && [ "$kb" -ge "$avail" ]; then
        ui_err "not enough space to archive $home; the home directory will be kept"
      elif tar -C "$(dirname -- "$home")" -czf "$d/home.tgz" -- "$(basename -- "$home")" 2>/dev/null && tar -tzf "$d/home.tgz" >/dev/null 2>&1; then
        remove_home=1
      else
        ui_err "archiving $home failed; the home directory will be kept"
      fi
    fi
  else
    ui_warn "home '$home' is shared, missing, not owned by $n, or a system path; it will NOT be removed"
  fi

  if [ "$remove_home" = "1" ]; then run userdel -r "$n" 2>/dev/null; else run userdel "$n"; fi
  if getent passwd "$n" >/dev/null; then ui_err "userdel did not remove $n; check the log"; return 1; fi
  jr_add "deleted account $n (home removed: $remove_home)" user_recreate "$d"
  for d in "/var/lib/AccountsService/users/$n" "/var/lib/AccountsService/icons/$n"; do
    if [ -e "$d" ]; then fx_quarantine "$d"; fi
  done
  ui_info "files owned by the old uid elsewhere on disk: find / -xdev -nouser 2>/dev/null"
  return 0
}

# fxm_sudoers_remove FILE LINENO SHA: remove one sudoers line; visudo-validated; keeps your sudo access
fxm_sudoers_remove() {
  local file=$1 tmp jid
  fx_begin || return $?
  [ -f "$file" ] || return 3
  line_locate "$file" "$2" "$3" || return 3
  tmp=$(mk_tmp) || return 1
  line_edit "$file" "$tmp" "$LL_N" remove || return 1
  chmod 440 "$tmp"
  if ! visudo -cf "$tmp" >/dev/null 2>&1; then
    rm -f -- "$tmp"; ui_err "the edited file fails 'visudo -c'; nothing was installed"; return 1
  fi
  _fx_commit_file "$tmp" "$file" "removed sudoers line $LL_N from $file" || return 1
  jid=$JR_LAST
  if visudo -c >/dev/null 2>&1 && _sudo_path_ok; then return 0; fi
  ui_err "sudo configuration invalid, or '$CFG_YOU' would lose sudo; restoring $file"
  if bk_restore "$FX_LAST_BACKUP" "$file"; then jr_mark_rolled "$jid"; else ui_err "RESTORE FAILED. Backup: $FX_LAST_BACKUP. Fix with: pkexec visudo, or from your root shell"; fi
  return 1
}

_sudo_path_ok() {
  [ -n "$CFG_YOU" ] || return 0
  sudo -l -U "$CFG_YOU" 2>/dev/null | grep -Eq '\(ALL( ?: ?ALL)?\) (NOPASSWD: )?ALL'
}

# ------------------------- interactive account auditor ------------------------

_users_table() {
  local n flags g
  {
    printf 'ACCOUNT\tUID\tCLASS\tSHELL\tPASSWORD\tPRIV-GROUPS\tFLAGS\n'
    for n in "${U_NAMES[@]}"; do
      case "${U_CLASS[$n]}" in system) [ "${1:-}" = "all" ] || continue ;; esac
      _pw_state "${U_PW[$n]-*}"
      flags=""
      [ "${U_UID[$n]}" = "0" ] && [ "$n" != "root" ] && flags+="UID0 "
      [ "$n" = "$CFG_YOU" ] && flags+="YOU "
      [ "$(_user_keys_count "$n")" != "0" ] && flags+="SSHKEYS "
      [ -e "/var/spool/cron/crontabs/$n" ] && flags+="CRON "
      g=$(id -nG "$n" 2>/dev/null | tr ' ' '\n' | grep -Ex 'sudo|adm|docker|shadow|disk|root|lxd|wheel|admin' | tr '\n' ',' | sed 's/,$//')
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$n" "${U_UID[$n]}" "${U_CLASS[$n]}" "${U_SHELL[$n]##*/}" "$PWS" "${g:--}" "${flags:--}"
    done
  } | ui_table
}

users_interactive() {
  local n g authorized=0
  ui_title "Account auditor"
  if ! gate_ok users; then
    ui_warn "The README account lists are not confirmed. You can look, but not change anything."
    ui_warn "Run 'cpkit readme <file>' and 'cpkit config confirm' first."
  fi
  while :; do
    _users_load
    echo
    echo "  admin/user = README-authorized   unlisted = not in README   suspicious = needs attention"
    _users_table "${1:-}"
    echo
    ask_line "Account to inspect (name), 'all' to include system accounts, or q:" || return 0
    n=$REPLY_LINE
    case "$n" in
      q|Q|"") return 0 ;;
      all) set -- all; continue ;;
    esac
    if [ -z "${U_UID[$n]:-}" ]; then ui_warn "no such account: $n"; continue; fi
    ui_h2 "$n"
    _user_evidence "$n" | sed 's/^/  /'
    echo
    echo "  k) keep (no change)        l) lock password         s) set shell to nologin"
    echo "  g) remove from a group     a) add to a group        p) set a new password"
    echo "  x) apply password aging    d) DELETE account        b) back"
    ask_key "  action:" "klsgapxdb" || continue
    case "$REPLY_KEY" in k|b) continue ;; esac
    if ! gate_ok users; then ui_err "blocked: README account lists are not confirmed"; continue; fi
    if [ "$authorized" = "0" ]; then
      apply_authorize "ACCOUNT CHANGES" || continue
      bk_init || continue
      authorized=1
    fi
    CUR_FINDING="users.manual:$n"
    case "$REPLY_KEY" in
      l) fxm_user_lock "$n" && ui_ok "locked $n" ;;
      s) fxm_user_shell "$n" /usr/sbin/nologin && ui_ok "shell set" ;;
      g) ask_line "  group to remove $n from:" && g=$REPLY_LINE && fx_group_del "$n" "$g" && ui_ok "removed $n from $g" ;;
      a) ask_line "  group to add $n to:" && g=$REPLY_LINE && fx_group_add "$n" "$g" && ui_ok "added $n to $g" ;;
      p) fxm_user_passwd "$n" && ui_ok "password changed" ;;
      x) if run chage -M "$PW_MAX_DAYS" -m "$PW_MIN_DAYS" -W "$PW_WARN_DAYS" "$n"; then
           jr_add "password aging for $n" user_chage "$n" "${U_MAX[$n]:-99999}" "${U_MIN[$n]:-0}" "${U_WARN[$n]:-7}"; ui_ok "aging applied"
         fi ;;
      d) fxm_user_delete "$n" && ui_ok "deleted $n" ;;
    esac
    score_event "users.manual:$n" "users.manual" "action $REPLY_KEY on $n" "applied"
    CUR_FINDING=manual
  done
}
