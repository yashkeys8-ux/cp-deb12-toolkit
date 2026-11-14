# shellcheck shell=bash
# 30_ssh.sh - OpenSSH server auditing and hardening.
#
# Decisions are based on the EFFECTIVE configuration (sshd -T). Fixes edit the
# active lines where they are defined (scoring engines usually read
# sshd_config itself), validate with 'sshd -t', and RELOAD rather than restart
# so existing sessions survive. Port, PasswordAuthentication and AllowUsers are
# never changed without a README basis.

SSHD_MAIN=/etc/ssh/sshd_config
SSHD_T=""

# key(lowercase)|Directive|want|compare|tier|risk|why
#   compare: eq (must equal) | le (number must be <= want) | lenz (number <= want and not 0)
SSH_POLICY='permitrootlogin|PermitRootLogin|no|eq|2|low|root can log in over SSH
permitemptypasswords|PermitEmptyPasswords|no|eq|2|low|accounts with empty passwords can log in
pubkeyauthentication|PubkeyAuthentication|yes|eq|2|low|public-key authentication is disabled
x11forwarding|X11Forwarding|no|eq|3|low|X11 forwarding is enabled
maxauthtries|MaxAuthTries|4|le|3|low|too many authentication attempts per connection
hostbasedauthentication|HostbasedAuthentication|no|eq|3|low|host-based authentication is enabled
ignorerhosts|IgnoreRhosts|yes|eq|3|low|.rhosts files are honoured
usepam|UsePAM|yes|eq|3|low|PAM is bypassed by sshd
logingracetime|LoginGraceTime|60|lenz|3|low|unauthenticated connections are held open too long
clientaliveinterval|ClientAliveInterval|300|lenz|3|low|idle sessions never time out
clientalivecountmax|ClientAliveCountMax|3|le|4|low|idle sessions are kept too long
permituserenvironment|PermitUserEnvironment|no|eq|4|low|users can inject environment variables
strictmodes|StrictModes|yes|eq|4|low|key file permission checks are disabled
gatewayports|GatewayPorts|no|eq|4|low|remote hosts may connect to forwarded ports
permittunnel|PermitTunnel|no|eq|4|low|tun device forwarding is allowed
allowtcpforwarding|AllowTcpForwarding|no|eq|4|med|TCP forwarding is allowed (may be needed for tunnels)
allowagentforwarding|AllowAgentForwarding|no|eq|4|med|agent forwarding is allowed'

mod_ssh_applicable() { have sshd && [ -f "$SSHD_MAIN" ]; }

mod_ssh_types() {
  deftype ssh.setting            policy     2 low  none     fxm_sshd_set          auto    "Set the sshd directive where it is defined, validate with sshd -t, reload"
  deftype ssh.password_auth      policy     4 med  services fxm_sshd_set          auto    "Set PasswordAuthentication to the value recorded in the configuration"
  deftype ssh.extra_port         suspicious 2 high services fxm_sshd_remove_port  auto    "Remove the extra sshd Port line (validated; refuses if you are connected through it)"
  deftype ssh.nonstandard_port   policy     4 med  none     none                  none    "sshd listens only on a non-standard port: decide from the README (SSH_PORT= in the config)"
  deftype ssh.authkey            suspicious 2 med  users    fx_remove_line        auto    "Remove this one authorized_keys entry (file backed up)"
  deftype ssh.rc_file            suspicious 4 med  none     fx_quarantine         auto    "Quarantine the SSH rc file that runs commands at login"
  deftype ssh.hostkey_perms      policy     2 low  none     fx_chmod              auto    "Set host key permissions (private 600, public 644, root:root)"
  deftype ssh.hostkey_exposed    policy     2 med  none     fxm_hostkey_regen     auto    "Regenerate the host key that was readable by others (old key backed up)"
  deftype ssh.banner             suspicious 4 low  none     fx_truncate           auto    "Empty the SSH banner file (original backed up)"
  deftype ssh.config_invalid     suspicious 4 high none     none                  none    "sshd configuration does not validate: fix by hand before any SSH change"
  deftype ssh.match_override     suspicious 4 med  none     none                  none    "Match block or unpackaged drop-in overrides hardening: review by hand"
  deftype ssh.access_restriction suspicious 4 high none     none                  none    "AllowUsers/DenyUsers/AllowGroups/DenyGroups/ForceCommand present: review against the README"
}

_ssh_load() {
  mkdir -p /run/sshd 2>/dev/null
  SSHD_T=$(sshd -T 2>/dev/null)
}
# _ssh_eff KEY: first effective value   _ssh_eff_all KEY: every value (Port, ListenAddress)
_ssh_eff() { printf '%s\n' "$SSHD_T" | awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }'; }
_ssh_eff_all() { printf '%s\n' "$SSHD_T" | awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print }'; }

_ssh_files() {
  printf '%s\n' "$SSHD_MAIN"
  ls -1 /etc/ssh/sshd_config.d/*.conf 2>/dev/null
}

# _ssh_where DIRECTIVE: "file:line: text" for every active occurrence
_ssh_where() {
  local f
  while IFS= read -r f; do
    grep -nHiE "^[[:space:]]*$1([[:space:]]|=)" "$f" 2>/dev/null
  done < <(_ssh_files)
}

mod_ssh_detect() {
  local key dir want cmp tier risk why cur bad f n line body ports p extra std mode owner fp comment user home cls ktype opts banner out
  local -a parts
  [ "${#U_NAMES[@]}" -gt 0 ] || _users_load
  if ! out=$(sshd -t 2>&1); then
    emit ssh.config_invalid invalid "sshd configuration fails validation (sshd -t)" "$out"
  fi
  _ssh_load
  if [ -z "$SSHD_T" ]; then
    inv ssh "sshd -T produced no output; effective-setting checks skipped"
  else
    while IFS='|' read -r key dir want cmp tier risk why; do
      [ -n "$key" ] || continue
      cur=$(_ssh_eff "$key")
      bad=0
      case "$cmp" in
        eq) [ "$cur" = "$want" ] || bad=1 ;;
        le) if ! [[ $cur =~ ^[0-9]+$ ]] || [ "$cur" -gt "$want" ]; then bad=1; fi ;;
        lenz) if ! [[ $cur =~ ^[0-9]+$ ]] || [ "$cur" -gt "$want" ] || [ "$cur" -eq 0 ]; then bad=1; fi ;;
      esac
      if [ "$bad" = "1" ]; then
        EMIT_TIER=$tier EMIT_RISK=$risk emit ssh.setting "$key" "sshd: $dir is '${cur:-unset}' (want $want): $why" \
          "effective: $key ${cur:-unset}
defined at: $(_ssh_where "$dir" | tr '\n' ';')" "$dir" "$want"
      fi
    done <<< "$SSH_POLICY"

    cur=$(_ssh_eff passwordauthentication)
    case "$CFG_SSH_PASSWORD_AUTH" in
      yes|no)
        if [ "$cur" != "$CFG_SSH_PASSWORD_AUTH" ]; then
          emit ssh.password_auth pwauth "sshd: PasswordAuthentication is '$cur' but the configuration says '$CFG_SSH_PASSWORD_AUTH'" \
            "effective: passwordauthentication $cur" PasswordAuthentication "$CFG_SSH_PASSWORD_AUTH"
        fi ;;
      *) inv ssh "PasswordAuthentication is '$cur' (left alone; set SSH_PASSWORD_AUTH=yes|no in the config if the README decides it)" ;;
    esac

    ports=$(_ssh_eff_all port | sort -un | tr '\n' ' ')
    extra=""; std=0
    for p in $ports; do
      if [ "$p" = "22" ]; then std=1; continue; fi
      in_list "$p" "${CFG_SSH_PORTS[@]}" || extra+="$p "
    done
    if [ -n "$extra" ]; then
      if [ "$std" = "1" ] || [ "$(printf '%s' "$ports" | wc -w)" -gt 1 ]; then
        for p in $extra; do
          emit ssh.extra_port "$p" "sshd also listens on port $p (not 22, not listed as SSH_PORT)" \
            "effective ports: $ports
$(_ssh_where Port)" "$p"
        done
      else
        emit ssh.nonstandard_port "$extra" "sshd listens only on port $extra" "effective ports: $ports
$(_ssh_where Port)"
      fi
    fi

    out=$(_ssh_where '(AllowUsers|DenyUsers|AllowGroups|DenyGroups|ForceCommand|AuthorizedKeysCommand|AuthorizedKeysFile)')
    if [ -n "$out" ]; then
      emit ssh.access_restriction access "sshd has access-control or key-location overrides" "$out"
    fi
    out=$(_ssh_where 'Match')
    if [ -n "$out" ]; then
      emit ssh.match_override match "sshd_config contains Match blocks (can re-enable weak settings per user/host)" \
        "$out
$(awk 'tolower($1) == "match" { p = 1 } p' "$SSHD_MAIN" 2>/dev/null | sed -n '1,25p')"
    fi
    for f in /etc/ssh/sshd_config.d/*.conf; do
      [ -f "$f" ] || continue
      if ! is_owned "$f"; then inv ssh "unpackaged sshd drop-in (read before sshd_config's own settings): $f: $(grep -vE '^[[:space:]]*(#|$)' "$f" | tr '\n' ';')"; fi
    done

    banner=$(_ssh_eff banner)
    if [ -n "$banner" ] && [ "$banner" != "none" ] && [ -s "$banner" ]; then
      if grep -Eq '[A-Za-z0-9+/]{24,}={0,2}|compromis|hack|pwn|owned' "$banner"; then
        emit ssh.banner "$banner" "SSH banner $banner contains encoded or taunting text" "$(sed -n '1,10p' "$banner")
$(decode_b64_tokens "$(cat "$banner")")" "$banner"
      else
        inv ssh "SSH banner in use: $banner"
      fi
    fi
  fi

  # host keys
  for f in /etc/ssh/ssh_host_*_key; do
    [ -f "$f" ] || continue
    mode=$(stat -c '%a' -- "$f"); owner=$(stat -c '%U' -- "$f")
    if [ "$mode" != "600" ] || [ "$owner" != "root" ]; then
      emit ssh.hostkey_perms "$f" "Host private key $f has mode $mode owner $owner (want 600 root)" "$(ls -l -- "$f")" "$f" 600 root root
      case "$mode" in
        *[4567]|*[4567]?) emit ssh.hostkey_exposed "$f" "Host private key $f was readable by group/other: treat it as disclosed" "$(ls -l -- "$f")" "$f" ;;
      esac
    fi
    if [ -f "$f.pub" ]; then
      mode=$(stat -c '%a' -- "$f.pub")
      if [ "$mode" != "644" ]; then
        emit ssh.hostkey_perms "$f.pub" "Host public key $f.pub has mode $mode (want 644)" "$(ls -l -- "$f.pub")" "$f.pub" 644 root root
      fi
    fi
  done

  # authorized_keys, one finding per key
  while IFS=: read -r user _x _uid _gid _gecos home _shell; do
    [ -n "$home" ] && [ -d "$home/.ssh" ] || continue
    cls=${U_CLASS[$user]:-unknown}
    for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      [ -f "$f" ] || continue
      if [ -L "$f" ]; then
        inv ssh "$f is a symlink to $(readlink -- "$f"); not parsed (inspect it by hand)"
        continue
      fi
      while IFS= read -r line; do
        n=${line%%:*}; body=${line#*:}
        read -r -a parts <<< "$body"
        ktype=""; opts=""; comment=""
        for p in "${!parts[@]}"; do
          case "${parts[$p]}" in
            ssh-*|ecdsa-*|sk-*) ktype=${parts[$p]}; comment="${parts[*]:$((p + 2))}"; [ "$p" -gt 0 ] && opts="${parts[*]:0:$p}"; break ;;
          esac
        done
        fp=$(printf '%s\n' "$body" | ssh-keygen -lf - 2>/dev/null | awk '{ print $2 }')
        if [ -n "$CFG_YOU" ] && [ "$user" = "$CFG_YOU" ]; then
          EMIT_RISK=high emit_line ssh.authkey "SSH key for YOUR account '$user' (removing it can end your own key-based SSH access): ${comment:-no comment} ${fp:-unparsed}" "$f" "$n" "$body" \
            "owner class: $cls   key type: ${ktype:-?}   options: ${opts:-none}"
          continue
        fi
        emit_line ssh.authkey "SSH key for '$user' ($cls): ${comment:-no comment} ${fp:-unparsed}" "$f" "$n" "$body" \
          "owner class: $cls   key type: ${ktype:-?}   options: ${opts:-none}
context: $(sed -n "$((n > 2 ? n - 2 : 1)),$((n + 1))p" "$f" | grep -E '^[[:space:]]*#' | tr '\n' ' ')"
      done < <(active_lines "$f")
    done
    if [ -f "$home/.ssh/rc" ]; then
      emit ssh.rc_file "$home/.ssh/rc" "SSH rc file runs commands at every login of '$user'" "$(sed -n '1,15p' "$home/.ssh/rc")" "$home/.ssh/rc"
    fi
  done < /etc/passwd
  if [ -f /etc/ssh/sshrc ] && ! is_owned /etc/ssh/sshrc; then
    emit ssh.rc_file /etc/ssh/sshrc "System-wide /etc/ssh/sshrc runs commands at every SSH login" "$(sed -n '1,15p' /etc/ssh/sshrc)" /etc/ssh/sshrc
  fi
  inv ssh "ssh service: enabled=$(systemctl is-enabled ssh 2>/dev/null) active=$(systemctl is-active ssh 2>/dev/null) socket=$(systemctl is-active ssh.socket 2>/dev/null)"
}

# ------------------------------ fixers ---------------------------------------

_ssh_reload() {
  if [ "$(systemctl is-active ssh 2>/dev/null)" = "active" ]; then
    run systemctl reload ssh >/dev/null 2>&1 || run systemctl restart ssh >/dev/null 2>&1
    sleep 1
    [ "$(systemctl is-active ssh 2>/dev/null)" = "active" ]
    return $?
  fi
  return 0
}

# _ssh_revert: restore every file changed in this fix (arrays SSH_BK / SSH_PATH / SSH_JID)
_ssh_revert() {
  local i
  for i in "${!SSH_PATH[@]}"; do
    if bk_restore "${SSH_BK[$i]}" "${SSH_PATH[$i]}"; then
      jr_mark_rolled "${SSH_JID[$i]}"
    else
      ui_err "RESTORE FAILED for ${SSH_PATH[$i]} (backup: ${SSH_BK[$i]})"
    fi
  done
  _ssh_reload || ui_err "ssh did not come back after restore: check 'systemctl status ssh' NOW, from your open session"
}

# fxm_sshd_set DIRECTIVE VALUE
fxm_sshd_set() {
  local dir=$1 val=$2 f touched=0 eff lk
  SSH_BK=(); SSH_PATH=(); SSH_JID=()
  fx_begin || return $?
  [[ $dir =~ ^[A-Za-z0-9]+$ ]] || return 1
  if ! sshd -t >/dev/null 2>&1; then ui_err "sshd configuration is already invalid; fix that by hand first"; return 1; fi
  while IFS= read -r f; do
    if grep -qiE "^[[:space:]]*$dir([[:space:]]|=)" "$f" 2>/dev/null; then
      fx_kv "$f" sp "$dir" "$val" @prematch || { _ssh_revert; return 1; }
      if [ "$FX_CHANGED" = "1" ]; then SSH_BK+=("$FX_LAST_BACKUP"); SSH_PATH+=("$FX_LAST_PATH"); SSH_JID+=("$JR_LAST"); fi
      touched=1
    fi
  done < <(_ssh_files)
  if [ "$touched" = "0" ] || ! grep -qiE "^[[:space:]]*$dir[[:space:]]" "$SSHD_MAIN"; then
    fx_kv "$SSHD_MAIN" sp "$dir" "$val" @prematch || { _ssh_revert; return 1; }
    if [ "$FX_CHANGED" = "1" ]; then SSH_BK+=("$FX_LAST_BACKUP"); SSH_PATH+=("$FX_LAST_PATH"); SSH_JID+=("$JR_LAST"); fi
  fi
  if ! sshd -t >/dev/null 2>&1; then
    ui_err "sshd -t failed after the edit; restoring"
    _ssh_revert
    return 1
  fi
  if ! _ssh_reload; then
    ui_err "ssh did not reload cleanly; restoring"
    _ssh_revert
    return 1
  fi
  jr_add "reload ssh after config rollback" reload sshd
  _ssh_load
  lk=$(printf '%s' "$dir" | tr 'A-Z' 'a-z')
  eff=$(_ssh_eff "$lk")
  if [ "$(printf '%s' "$eff" | tr 'A-Z' 'a-z')" != "$(printf '%s' "$val" | tr 'A-Z' 'a-z')" ]; then
    ui_warn "$dir is written as '$val' but the effective value is still '$eff' (a Match block or an earlier Include wins). Review by hand."
    return 4
  fi
  return 0
}

# fxm_sshd_remove_port PORT
fxm_sshd_remove_port() {
  local port=$1 f n line sha removed=0
  SSH_BK=(); SSH_PATH=(); SSH_JID=()
  fx_begin || return $?
  [[ $port =~ ^[0-9]+$ ]] || return 1
  if in_list "$port" "${CFG_SSH_PORTS[@]}"; then ui_err "port $port is listed as SSH_PORT in the configuration"; return 1; fi
  case "${SSH_CONNECTION:-}" in *" $port") ui_err "you are connected through port $port; not removing it"; return 1 ;; esac
  ask_yn "  Is anyone (including you) connected to this machine over SSH on port $port right now?" y && { ui_err "not removing port $port while it is in use"; return 1; }
  while IFS= read -r f; do
    while IFS= read -r line; do
      n=${line%%:*}
      sha=$(line_sha "${line#*:}")
      fx_remove_line "$f" "$n" "$sha" || { _ssh_revert; return 1; }
      SSH_BK+=("$FX_LAST_BACKUP"); SSH_PATH+=("$FX_LAST_PATH"); SSH_JID+=("$JR_LAST")
      removed=$((removed + 1))
    done < <(grep -nE "^[[:space:]]*[Pp]ort[[:space:]]+$port[[:space:]]*$" "$f" 2>/dev/null | sort -t: -k1,1nr)
  done < <(_ssh_files)
  [ "$removed" -gt 0 ] || return 3
  if ! sshd -t >/dev/null 2>&1 || ! _ssh_reload; then
    ui_err "sshd validation or reload failed; restoring"
    _ssh_revert
    return 1
  fi
  jr_add "reload ssh after config rollback" reload sshd
  ui_info "removed $removed Port line(s). If no Port line remains sshd uses 22. Check any UFW rule for port $port."
  return 0
}

# fxm_hostkey_regen KEYFILE
fxm_hostkey_regen() {
  local f=$1 t
  fx_begin || return $?
  case "$f" in /etc/ssh/ssh_host_*_key) ;; *) return 1 ;; esac
  [ -f "$f" ] || return 3
  t=${f#/etc/ssh/ssh_host_}; t=${t%_key}
  case "$t" in rsa|ecdsa|ed25519) ;; *) ui_err "unknown host key type: $t"; return 1 ;; esac
  bk_file "$f" || { ui_err "backup failed; key not regenerated"; return 1; }
  jr_add "regenerated host key $f" restore_file "$f" "$BK_LAST" ""
  if [ -f "$f.pub" ]; then
    bk_file "$f.pub" || return 1
    jr_add "regenerated host key $f.pub" restore_file "$f.pub" "$BK_LAST" ""
  fi
  rm -f -- "$f" "$f.pub"
  if ! run ssh-keygen -q -t "$t" -f "$f" -N ""; then ui_err "ssh-keygen failed; restore with 'cpkit rollback'"; return 1; fi
  chmod 600 "$f"; chmod 644 "$f.pub"; chown root:root "$f" "$f.pub"
  if ! sshd -t >/dev/null 2>&1; then ui_err "sshd -t fails with the new key; restore with 'cpkit rollback'"; return 1; fi
  _ssh_reload
  ui_info "clients that connected before will see a host-key-changed warning (expected)"
  return 0
}
