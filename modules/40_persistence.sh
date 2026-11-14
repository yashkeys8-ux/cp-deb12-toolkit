# shellcheck shell=bash
# 40_persistence.sh - persistence and backdoor discovery: cron, at, systemd
# units/timers/sockets/drop-ins, startup scripts, shell startup files, PATH
# shadowing, ld.so.preload, MOTD, tmpfiles.d, XDG autostart, GRUB, SUID/SGID,
# file capabilities, suspicious processes, shell history.
#
# "malicious" is used only for strong indicators (reverse-shell syntax, an
# init=/bin/bash boot entry, a preload library). Everything else is
# "suspicious" and is yours to judge. Fixes quarantine; they never delete.

# SUID/SGID files that Debian 12 packages legitimately ship (full paths, merged /usr).
SUID_BASELINE=' /usr/bin/passwd /usr/bin/chfn /usr/bin/chsh /usr/bin/gpasswd /usr/bin/newgrp /usr/bin/su /usr/bin/sudo
 /usr/bin/mount /usr/bin/umount /usr/bin/pkexec /usr/bin/fusermount3 /usr/bin/fusermount /usr/bin/ntfs-3g
 /usr/bin/chage /usr/bin/expiry /usr/bin/crontab /usr/bin/ssh-agent /usr/bin/wall /usr/bin/write /usr/bin/dotlockfile
 /usr/bin/at /usr/bin/plocate /usr/bin/dotlock.mailutils /usr/bin/screen /usr/bin/newuidmap /usr/bin/newgidmap
 /usr/bin/vmware-user-suid-wrapper /usr/bin/lockfile /usr/bin/procmail /usr/bin/bsd-write /usr/bin/mlocate
 /usr/lib/xorg/Xorg.wrap /usr/lib/openssh/ssh-keysign /usr/lib/dbus-1.0/dbus-daemon-launch-helper
 /usr/lib/polkit-1/polkit-agent-helper-1 /usr/libexec/polkit-agent-helper-1 /usr/sbin/unix_chkpwd /usr/sbin/pppd
 /usr/sbin/exim4 /usr/sbin/postdrop /usr/sbin/postqueue /usr/sbin/mount.nfs /usr/sbin/mount.cifs
 /usr/sbin/pam_extrausers_chkpwd /usr/lib/x86_64-linux-gnu/utempter/utempter /usr/libexec/camel-lock-helper-1.2
 /usr/lib/chromium/chrome-sandbox /usr/lib/snapd/snap-confine /usr/lib/eject/dmcrypt-get-device
 /usr/libexec/spice-gtk-x86_64-linux-gnu/spice-client-glib-usb-acl-helper /usr/sbin/sensible-mda /usr/bin/ksu '
# Programs that give a root shell or arbitrary file access when SUID (subset of GTFOBins).
SUID_GTFO_RE='/(find|vim?|vim\.(basic|tiny)|nano|less|more|bash|sh|dash|zsh|ksh|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua[0-9.]*|node|cp|mv|tar|zip|unzip|awk|gawk|mawk|nmap|env|tee|dd|nc|nc\.[a-z]+|ncat|socat|git|systemctl|chmod|chown|xxd|base64|strace|gdb|wget|curl|rsync|openssl|busybox|journalctl|taskset|nohup|cat|head|tail|sed|ed|man|expect|script|ftp|scp|docker|tclsh[0-9.]*|time|watch|xargs|nice|ionice|timeout|stdbuf|make|pip[0-9.]*|apt|apt-get|dpkg)$'
CAPS_BASELINE=' /usr/bin/ping /usr/bin/mtr-packet /usr/sbin/mtr-packet /usr/bin/dumpcap /usr/bin/gnome-keyring-daemon /usr/bin/fping
 /usr/bin/traceroute6.iputils /usr/bin/clockdiff /usr/bin/arping /usr/lib/snapd/snap-confine /usr/bin/kwin_wayland
 /usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper /usr/libexec/gstreamer-1.0/gst-ptp-helper '
CAPS_DANGER_RE='cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module|chown|fowner|setfcap|sys_rawio)|=ep$|^=|all='
ELF_EXPECTED='sudo su passwd ssh sshd login ls ps ss cat bash id who find grep systemctl crontab apt apt-get dpkg ip mount chmod chown'
STOCK_INTERP_RE='^/(usr/)?(s?bin)/(ba|da)?sh$|^/usr/bin/(env|python3|perl)$'

mod_persistence_applicable() { return 0; }

mod_persistence_types() {
  deftype cron.suspicious_line    malicious  2 med none  fx_remove_line        auto    "Remove this one cron line (file backed up)"
  deftype cron.unlisted_crontab   suspicious 2 med users fx_quarantine         auto    "Quarantine the crontab of an account that is not README-authorized"
  deftype cron.unowned_file       suspicious 2 med none  fx_quarantine         auto    "Quarantine the hidden or non-packaged cron file"
  deftype cron.perms              policy     2 low none  fx_chmod              auto    "Remove group/other write access from the cron path"
  deftype cron.root_entry         suspicious 3 med none  fx_remove_line        auto    "Remove this line from root's crontab (the training reference expects an empty root crontab; evidence is backed up)"
  deftype cron.user_entry         suspicious 4 med none  fx_remove_line        auto    "Remove this line from the user's crontab (Debian creates no user crontabs; evidence is backed up)"
  deftype initd.unowned           suspicious 3 med none  fxm_quarantine_post   auto    "Quarantine the non-packaged /etc/init.d script and reload systemd (removes its generated unit)"
  deftype initd.modified          suspicious 3 med none  fxm_conffile_restore  auto    "Restore the package's original copy of the modified init script (modified copy backed up; rollback puts it back)"
  deftype initd.rc_link           suspicious 4 med none  none                  none    "rc?.d start link points outside /etc/init.d or at a non-packaged script: inspect, then remove the link by hand"
  deftype at.job                  suspicious 4 med none  fx_quarantine         auto    "Quarantine the pending at job"
  deftype persist.payload         suspicious 2 med none  fx_quarantine         auto    "Quarantine the non-packaged file that a suspicious job or unit runs"
  deftype systemd.unowned_unit    suspicious 2 med none  fxm_unit_neutralize   auto    "Stop and disable the non-packaged unit, then quarantine its unit file"
  deftype systemd.exec_injection  suspicious 2 med none  fxm_unit_remove_line  auto    "Remove the injected Exec line from the unit file and reload systemd"
  deftype systemd.dropin          suspicious 4 med none  fxm_quarantine_post   auto    "Quarantine the non-packaged drop-in and reload systemd"
  deftype systemd.odd_symlink     suspicious 4 med none  fxm_quarantine_post   auto    "Quarantine the unit symlink that points outside systemd's directories"
  deftype startup.rc_local        suspicious 4 med none  fx_remove_line        auto    "Remove this line from /etc/rc.local"
  deftype startup.shell_line      suspicious 4 low none  fx_remove_line        auto    "Remove this line from the shell startup file"
  deftype startup.unowned_file    suspicious 4 med none  fx_quarantine         auto    "Quarantine the non-packaged startup file"
  deftype motd.script             suspicious 2 med none  fx_quarantine         auto    "Quarantine the non-packaged MOTD script (runs as root at every login)"
  deftype path.shadow             suspicious 2 med none  fx_quarantine         auto    "Quarantine the file or hidden directory that shadows a system command"
  deftype bin.replaced            malicious  4 med none  fxm_pkg_reinstall     partial "System binary is a script: reinstall the owning package"
  deftype preload.ld_so           malicious  2 med none  fx_truncate           auto    "Empty /etc/ld.so.preload (original backed up)"
  deftype preload.ld_conf         suspicious 4 med none  fxm_quarantine_post   auto    "Quarantine the non-packaged ld.so.conf.d file and run ldconfig"
  deftype tmpfiles.sticky         policy     2 low none  fx_replace_line       auto    "Restore the sticky bit (1777) on the temp directory entry"
  deftype grub.script             suspicious 2 med none  fxm_quarantine_post   auto    "Quarantine the non-stock /etc/grub.d script and run update-grub"
  deftype grub.cmdline            suspicious 4 high none none                  none    "Kernel command line or grub.cfg boots into a shell: edit /etc/default/grub by hand, then update-grub"
  deftype suid.unowned            suspicious 2 med none  fx_quarantine         auto    "Quarantine the non-packaged SUID/SGID file"
  deftype suid.unexpected         suspicious 4 med none  fx_chmod              auto    "Remove the SUID/SGID bit that Debian does not ship on this file"
  deftype caps.unexpected         suspicious 4 med none  fxm_cap_remove        auto    "Remove the file capabilities (previous value journaled)"
  deftype proc.suspicious         suspicious 3 med none  fxm_proc_kill         manual  "Terminate the process (find and fix what starts it first, or it returns)"
  deftype hist.sensitive          policy     2 low none  fxm_history_clear     auto    "Empty the shell history file (original kept in backups; do forensics first)"
}

# _cmd_class TEXT -> CLS: malicious | suspicious | ""
_cmd_class() {
  CLS=""
  if printf '%s' "$1" | grep -Eq "$RE_STRONG"; then CLS=malicious; return; fi
  if printf '%s' "$1" | grep -Eq "$RE_WEAK|(^|[[:space:]=])/(tmp|var/tmp|dev/shm)/|/\.[A-Za-z0-9_]"; then CLS=suspicious; fi
}

# _unowned_paths TEXT: existing regular files named in TEXT that no package ships
_unowned_paths() {
  local p
  while IFS= read -r p; do
    [ -f "$p" ] || continue
    is_scoring_path "$p" && continue
    case "$p" in /proc/*|/sys/*|/dev/*) continue ;; esac
    is_owned "$p" || printf '%s\n' "$p"
  done < <(printf '%s\n' "$1" | grep -oE '(/[A-Za-z0-9._+@-]+)+' | sort -u)
}

_emit_payloads() {   # TEXT WHY
  local p
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    emit persist.payload "$p" "Non-packaged file run by $2: $p" "$(ls -l -- "$p")
$(head -c 600 -- "$p" | tr -cd '[:print:]\n' | sed -n '1,12p')" "$p"
  done < <(_unowned_paths "$1")
}

_scan_cron() {
  local f n line body owner d mode payload
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      [[ $body =~ ^[[:space:]]*[A-Za-z_]+= ]] && continue
      _cmd_class "$body"
      payload=$(_unowned_paths "$body")
      if [ "$CLS" = "malicious" ]; then
        emit_line cron.suspicious_line "Cron entry with reverse-shell/remote-exec syntax in $f" "$f" "$n" "$body" "$(decode_b64_tokens "$body")"
      elif [ "$CLS" = "suspicious" ] || [ -n "$payload" ]; then
        EMIT_CLASS=suspicious emit_line cron.suspicious_line "Cron entry worth reviewing in $f" "$f" "$n" "$body" "non-packaged targets: ${payload:-none}
$(decode_b64_tokens "$body")"
      else
        case "$f" in
          /var/spool/cron/crontabs/root)
            # equivalent of 'crontab -u root -l': any active line is surfaced
            emit_line cron.root_entry "root's crontab runs: $body" "$f" "$n" "$body" "targets: $(printf '%s\n' "$body" | grep -oE '(/[A-Za-z0-9._+@-]+)+' | while IFS= read -r p; do printf '%s(%s) ' "$p" "$( [ -e "$p" ] && { is_owned "$p" && echo packaged || echo NOT-packaged; } || echo missing)"; done)" ;;
          /var/spool/cron/crontabs/*)
            emit_line cron.user_entry "crontab of '${f##*/}' runs: $body" "$f" "$n" "$body" ;;
          *) inv persistence "cron entry: $f:$n: $body" ;;
        esac
      fi
      if [ -n "$CLS" ] || [ -n "$payload" ]; then _emit_payloads "$body" "cron ($f)"; fi
    done < <(active_lines "$f")
  done < <(printf '%s\n' /etc/crontab /etc/anacrontab; find /etc/cron.d /var/spool/cron/crontabs -maxdepth 1 -type f 2>/dev/null)
  inv persistence "user crontabs present (crontab -u NAME -l): $(ls -1A /var/spool/cron/crontabs 2>/dev/null | tr '\n' ' ')"
  inv persistence "cron.allow: $( [ -f /etc/cron.allow ] && tr '\n' ' ' < /etc/cron.allow || echo absent)   cron.deny: $( [ -f /etc/cron.deny ] && tr '\n' ' ' < /etc/cron.deny || echo absent)   spool dir: $(stat -c '%a %U:%G' /var/spool/cron/crontabs 2>/dev/null)"

  if gate_ok users; then
    for f in /var/spool/cron/crontabs/*; do
      [ -f "$f" ] || continue
      owner=${f##*/}
      if [ "$owner" != "root" ] && ! is_authorized "$owner"; then
        emit cron.unlisted_crontab "$f" "Crontab exists for '$owner', who is not README-authorized" "$(grep -vE '^[[:space:]]*(#|$)' "$f" | sed -n '1,10p')" "$f"
      fi
    done
  fi

  while IFS= read -r f; do
    case "${f##*/}" in .placeholder) continue ;; esac
    is_owned "$f" && continue
    _cmd_class "$(cat -- "$f" 2>/dev/null)"
    case "${f##*/}" in
      .*) EMIT_CLASS=${CLS:-suspicious} emit cron.unowned_file "$f" "Hidden file in a cron directory: $f" "$(sed -n '1,15p' "$f")" "$f" ;;
      *) EMIT_CLASS=${CLS:-suspicious} EMIT_TIER=4 emit cron.unowned_file "$f" "Non-packaged cron file: $f" "$(sed -n '1,15p' "$f")" "$f" ;;
    esac
    _emit_payloads "$(grep -vE '^[[:space:]]*#' "$f" 2>/dev/null)" "cron ($f)"
  done < <(find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly -maxdepth 1 -type f 2>/dev/null)

  for d in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [ -e "$d" ] || continue
    mode=$(stat -c '%a' -- "$d")
    case "$mode" in
      *[2367]|*[2367]?) emit cron.perms "$d" "$d is writable by group/other (mode $mode)" "$(ls -ld -- "$d")" "$d" go-w ;;
    esac
  done

  for f in /var/spool/cron/atjobs/*; do
    [ -f "$f" ] || continue
    emit at.job "$f" "Pending at job: $f" "$(tail -n 8 -- "$f")" "$f"
  done
}

_scan_units() {
  local f base n line body cmd bin worst note state link target
  while IFS= read -r f; do
    base=${f##*/}
    [[ $base =~ $SCORING_NAME_RE ]] && continue
    is_scoring_path "$f" && continue
    if is_owned "$f"; then
      while IFS= read -r line; do
        n=${line%%:*}; body=${line#*:}
        cmd=${body#*=}; cmd=${cmd#"${cmd%%[!@+!:-]*}"}
        bin=${cmd%% *}
        _cmd_class "$cmd"
        if [ "$CLS" = "malicious" ]; then
          EMIT_CLASS=malicious emit_line systemd.exec_injection "Packaged unit $base runs a reverse-shell style command" "$f" "$n" "$body"
        elif [ -f "$bin" ] && ! is_owned "$bin" && ! [[ $bin =~ $STOCK_INTERP_RE ]]; then
          emit_line systemd.exec_injection "Packaged unit $base runs a non-packaged program: $bin" "$f" "$n" "$body" "$(sed -n '1,12p' "$bin" 2>/dev/null | tr -cd '[:print:]\n')"
          _emit_payloads "$cmd" "unit $base"
        fi
      done < <(grep -nE '^Exec(Start|StartPre|StartPost|Stop|StopPost|Reload)=' "$f" 2>/dev/null)
      continue
    fi
    worst=""
    while IFS= read -r body; do
      _cmd_class "${body#*=}"
      if [ "$CLS" = "malicious" ]; then worst=malicious; elif [ -n "$CLS" ] && [ -z "$worst" ]; then worst=suspicious; fi
    done < <(grep -E '^Exec[A-Za-z]*=' "$f" 2>/dev/null)
    note=""
    case "$base" in
      *.socket) [ -n "$(find /etc/systemd /usr/lib/systemd -name "${base%.socket}.service" -o -name "${base%.socket}@.service" 2>/dev/null | head -n 1)" ] \
                  || note="socket has NO matching service unit (nothing legitimate to activate)" ;;
    esac
    state="enabled=$(systemctl is-enabled "$base" 2>/dev/null) active=$(systemctl is-active "$base" 2>/dev/null)"
    EMIT_CLASS=${worst:-suspicious} emit systemd.unowned_unit "$f" "Non-packaged systemd unit: $base ($state)" \
      "$f   $note
$(grep -vE '^[[:space:]]*(#|$)' "$f" | sed -n '1,25p')" "$base" "$f"
    _emit_payloads "$(grep -E '^Exec[A-Za-z]*=' "$f" 2>/dev/null)" "unit $base"
  done < <(find /etc/systemd/system /usr/lib/systemd/system /usr/local/lib/systemd/system /etc/systemd/user /usr/lib/systemd/user \
             /root/.config/systemd/user /home/*/.config/systemd/user -type f \
             \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' \) 2>/dev/null)

  while IFS= read -r f; do
    is_owned "$f" && continue
    is_scoring_path "$f" && continue
    _cmd_class "$(grep -E '^Exec[A-Za-z]*=' "$f" 2>/dev/null)"
    EMIT_CLASS=${CLS:-suspicious} emit systemd.dropin "$f" "Non-packaged systemd drop-in: $f" "$(grep -vE '^[[:space:]]*(#|$)' "$f" | sed -n '1,20p')" daemon-reload "$f"
    _emit_payloads "$(grep -E '^Exec[A-Za-z]*=' "$f" 2>/dev/null)" "drop-in $f"
  done < <(find /etc/systemd/system /etc/systemd/user /usr/lib/systemd/system -path '*.d/*.conf' -type f 2>/dev/null)

  while IFS= read -r link; do
    target=$(readlink -f -- "$link" 2>/dev/null)
    case "$target" in
      /dev/null|/usr/lib/systemd/*|/lib/systemd/*|/etc/systemd/*|/usr/local/lib/systemd/*|"") continue ;;
    esac
    is_scoring_path "$target" && continue
    emit systemd.odd_symlink "$link" "Unit link points outside systemd's directories: $link -> $target" "$(ls -l -- "$link")" daemon-reload "$link"
  done < <(find /etc/systemd/system -type l 2>/dev/null)

  inv persistence "enabled timers: $(systemctl list-unit-files --type=timer --state=enabled --no-legend 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"
  inv persistence "listening sockets: $(systemctl list-sockets --no-legend 2>/dev/null | awk '{print $1 "->" $NF}' | tr '\n' ' ' | cut -c1-600)"
}

_startup_files() {
  local h
  printf '%s\n' /etc/profile /etc/bash.bashrc /etc/environment /etc/zsh/zshrc /etc/zsh/zshenv /etc/zsh/zprofile
  ls -1 /etc/profile.d/* /etc/skel/.bashrc /etc/skel/.profile 2>/dev/null
  while IFS=: read -r _n _p _u _g _c h _s; do
    case "$h" in /root|/home/*) ;; *) continue ;; esac
    ls -1 "$h"/.bashrc "$h"/.profile "$h"/.bash_profile "$h"/.bash_login "$h"/.bash_aliases "$h"/.bash_logout "$h"/.zshrc "$h"/.zprofile 2>/dev/null
  done < /etc/passwd
}

_scan_shell_startup() {
  local f n line body name val ben why
  local re_alias='^[[:space:]]*alias[[:space:]]+(sudo|su|ls|cd|cat|apt|apt-get|passwd|ssh|rm|cp|mv|ps|ufw|chmod|chown|useradd|userdel|nano|vi|vim|systemctl|id|whoami|netstat|ss|crontab|history)=(.*)$'
  local re_func='^[[:space:]]*(function[[:space:]]+)?(sudo|su|ssh|passwd|ls|cd)[[:space:]]*\(\)'
  local re_env='(^|[[:space:];])(export[[:space:]]+)?(LD_PRELOAD|LD_LIBRARY_PATH|PROMPT_COMMAND|BASH_ENV)='
  local re_path='(^|[[:space:];])(export[[:space:]]+)?PATH=[^#]*(/tmp|/dev/shm|/var/tmp|/\.[A-Za-z0-9_]|(^|[=:])\.(:|$)|::)'
  local re_hist='(HISTFILE=/dev/null|unset[[:space:]]+HISTFILE|HISTSIZE=0|HISTFILESIZE=0|set[[:space:]]+\+o[[:space:]]+history)'
  local re_trap='^[[:space:]]*trap[[:space:]].*(DEBUG|EXIT)'
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      why=""
      _cmd_class "$body"
      if [ "$CLS" = "malicious" ]; then
        EMIT_CLASS=malicious emit_line startup.shell_line "Shell startup file $f runs a reverse-shell style command" "$f" "$n" "$body"
        continue
      fi
      if [[ $body =~ $re_alias ]]; then
        name=${BASH_REMATCH[1]}; val=${BASH_REMATCH[2]}
        ben="^['\"]?${name}( +-[-A-Za-z=]+)*['\"]?[[:space:]]*\$"
        [[ $val =~ $ben ]] || why="alias replaces the '$name' command"
      elif [[ $body =~ $re_func ]]; then why="function overrides '${BASH_REMATCH[2]}'"
      elif [[ $body =~ $re_env ]]; then why="sets ${BASH_REMATCH[3]}"
      elif [[ $body =~ $re_path ]]; then why="PATH includes a temp, hidden or relative directory"
      elif [[ $body =~ $re_hist ]]; then why="disables shell history"
      elif [[ $body =~ $re_trap ]]; then why="installs a DEBUG/EXIT trap"
      elif printf '%s' "$body" | grep -Eq '\b(curl|wget|nc|ncat|socat)\b'; then why="runs a network tool at login"
      fi
      if [ -n "$why" ]; then
        emit_line startup.shell_line "$f: $why" "$f" "$n" "$body"
        _emit_payloads "$body" "shell startup ($f)"
      fi
    done < <(active_lines "$f")
  done < <(_startup_files | sort -u)

  for f in /etc/profile.d/* /etc/xdg/autostart/*.desktop /root/.config/autostart/* /home/*/.config/autostart/*; do
    [ -f "$f" ] || continue
    case "$f" in /root/*|/home/*) ;; *) is_owned "$f" && continue ;; esac
    is_scoring_path "$f" && continue
    _cmd_class "$(grep -vE '^[[:space:]]*#' "$f" 2>/dev/null)"
    EMIT_CLASS=${CLS:-suspicious} emit startup.unowned_file "$f" "Non-packaged startup file: $f" "$(grep -vE '^[[:space:]]*(#|$)' "$f" | sed -n '1,15p')" "$f"
  done

  if [ -f /etc/rc.local ]; then
    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      case "$(printf '%s' "$body" | tr -d '[:space:]')" in exit0) continue ;; esac
      _cmd_class "$body"
      EMIT_CLASS=${CLS:-suspicious} emit_line startup.rc_local "/etc/rc.local runs at boot: $body" /etc/rc.local "$n" "$body"
      _emit_payloads "$body" "rc.local"
    done < <(active_lines /etc/rc.local)
  fi

  for f in /etc/update-motd.d/*; do
    [ -f "$f" ] || continue
    is_owned "$f" && continue
    if grep -Eq "$RE_STRONG|\b(curl|wget|nc|ncat)\b" "$f" 2>/dev/null; then
      EMIT_CLASS=malicious emit motd.script "$f" "Non-packaged MOTD script contacts the network: $f" "$(sed -n '1,20p' "$f")" "$f"
    else
      emit motd.script "$f" "Non-packaged MOTD script: $f" "$(sed -n '1,20p' "$f")" "$f"
    fi
  done
}

_scan_path_and_loader() {
  local d f b c first libs p new
  while IFS= read -r d; do
    is_owned "$d" && continue
    libs=""
    for f in "$d"/*; do
      [ -f "$f" ] && [ -x "$f" ] || continue
      b=${f##*/}
      if [ -e "/usr/bin/$b" ] || [ -e "/usr/sbin/$b" ]; then libs+="$b "; fi
    done
    if [ -n "$libs" ]; then
      emit path.shadow "$d" "Hidden directory holds look-alikes of system commands: $d ($libs)" "$(ls -la -- "$d" | sed -n '1,15p')
$(for f in "$d"/*; do [ -f "$f" ] && { echo "--- $f"; head -c 400 -- "$f" | tr -cd '[:print:]\n'; }; done | sed -n '1,25p')" "$d"
    else
      inv persistence "hidden directory (see forensics): $d"
    fi
  done < <(find /usr /opt /var/lib /etc /srv -maxdepth 3 -type d -name '.?*' 2>/dev/null)

  for f in /usr/local/bin/* /usr/local/sbin/*; do
    [ -f "$f" ] || continue
    is_owned "$f" && continue
    is_scoring_path "$f" && continue
    b=${f##*/}
    if [ -e "/usr/bin/$b" ] || [ -e "/usr/sbin/$b" ]; then
      emit path.shadow "$f" "$f shadows the system command '$b' (earlier in PATH)" "$(ls -l -- "$f")
$(head -c 500 -- "$f" | tr -cd '[:print:]\n')" "$f"
    else
      inv persistence "non-packaged executable: $f"
    fi
  done

  for c in $ELF_EXPECTED; do
    for d in /usr/bin /usr/sbin; do
      f="$d/$c"
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      first=$(head -c 2 -- "$f" 2>/dev/null)
      if [ "$first" = "#!" ]; then
        p=$(pkg_of "$f")
        if [ -n "$p" ]; then
          emit bin.replaced "$f" "$f should be a compiled binary but is a script" "$(head -c 500 -- "$f" | tr -cd '[:print:]\n')" "$p"
        else
          EMIT_FIXER=none EMIT_UNDO=none emit bin.replaced "$f" "$f is a script and no package claims it" "$(head -c 500 -- "$f" | tr -cd '[:print:]\n')"
        fi
      fi
    done
  done

  if [ -s /etc/ld.so.preload ] && grep -qvE '^[[:space:]]*(#|$)' /etc/ld.so.preload; then
    emit preload.ld_so preload "/etc/ld.so.preload forces a library into every program" "$(cat /etc/ld.so.preload)" /etc/ld.so.preload
    _emit_payloads "$(cat /etc/ld.so.preload)" "ld.so.preload"
  fi
  for f in /etc/ld.so.conf.d/*.conf; do
    [ -f "$f" ] || continue
    is_owned "$f" && continue
    emit preload.ld_conf "$f" "Non-packaged library search path file: $f" "$(cat -- "$f")" ldconfig "$f"
  done

  for f in /etc/tmpfiles.d/*.conf; do
    [ -f "$f" ] || continue
    while IFS= read -r c; do
      first=${c%%:*}; b=${c#*:}
      new=$(printf '%s\n' "$b" | awk '{ $3 = "1777"; print }')
      emit_line tmpfiles.sticky "$f sets a temp directory without the sticky bit" "$f" "$first" "$b" "" "$new"
    done < <(grep -nE '^[dDvq][[:space:]]+/(tmp|var/tmp)[[:space:]]+0?[0-7]{3}([[:space:]]|$)' "$f" 2>/dev/null)
  done
}

_scan_grub() {
  local f ev
  for f in /etc/grub.d/*; do
    [ -f "$f" ] || continue
    is_owned "$f" && continue
    if grep -Eq 'init=/|menuentry' "$f" 2>/dev/null; then
      EMIT_CLASS=malicious emit grub.script "$f" "Non-stock GRUB script defines a boot entry: $f" "$(sed -n '1,25p' "$f")" update-grub "$f"
    else
      emit grub.script "$f" "Non-stock file in /etc/grub.d: $f" "$(sed -n '1,25p' "$f")" update-grub "$f"
    fi
  done
  ev=$(grep -nHE '^[[:space:]]*GRUB_CMDLINE[A-Z_]*=.*(init=|[" ]single([" ]|$)|[" ]1([" ]|$))' /etc/default/grub /etc/default/grub.d/*.cfg 2>/dev/null)
  if [ -n "$ev" ]; then emit grub.cmdline default "GRUB default command line boots into a shell or single-user mode" "$ev"; fi
  ev=$(grep -nE 'init=/(usr/)?bin/(ba|da)?sh' /boot/grub/grub.cfg 2>/dev/null | sed -n '1,8p')
  if [ -n "$ev" ]; then emit grub.cmdline grubcfg "/boot/grub/grub.cfg contains an entry that boots straight into a root shell" "$ev"; fi
}

_scan_suid_caps() {
  local f p caps line
  if [ "${CPKIT_FAST:-0}" = "1" ]; then inv persistence "CPKIT_FAST=1: SUID/SGID and capability scans skipped"; return 0; fi
  while IFS= read -r f; do
    is_scoring_path "$f" && continue
    case "$SUID_BASELINE" in *" $f "*) continue ;; esac
    if ! is_owned "$f"; then
      emit suid.unowned "$f" "Non-packaged SUID/SGID file: $f" "$(ls -l -- "$f")
$(head -c 300 -- "$f" | tr -cd '[:print:]\n' | sed -n '1,6p')" "$f"
    elif [[ $f =~ $SUID_GTFO_RE ]]; then
      EMIT_RISK=low emit suid.unexpected "$f" "SUID/SGID bit on $f gives a root shell or arbitrary file access" "$(ls -l -- "$f")   package: $(pkg_of "$f")" "$f" "u-s,g-s"
    else
      emit suid.unexpected "$f" "SUID/SGID bit on $f is not in the Debian 12 baseline (review)" "$(ls -l -- "$f")   package: $(pkg_of "$f")" "$f" "u-s,g-s"
    fi
  done < <(find / \( "${FIND_PRUNE[@]}" \) -prune -o -type f -perm /6000 -print 2>/dev/null)

  have getcap || { inv persistence "getcap not installed: capability scan skipped"; return 0; }
  while IFS= read -r line; do
    f=${line% *}; caps=${line##* }
    [ -f "$f" ] || continue
    is_scoring_path "$f" && continue
    if [[ $SUID_BASELINE$CAPS_BASELINE == *" $f "* ]] && is_owned "$f" && ! printf '%s' "$caps" | grep -Eq "$CAPS_DANGER_RE"; then continue; fi
    if printf '%s' "$caps" | grep -Eq "$CAPS_DANGER_RE"; then
      emit caps.unexpected "$f" "Dangerous file capability on $f: $caps" "$line   packaged: $(is_owned "$f" && echo yes || echo no)" "$f"
    else
      EMIT_RISK=low emit caps.unexpected "$f" "File capability outside the Debian 12 baseline on $f: $caps" "$line   packaged: $(is_owned "$f" && echo yes || echo no)" "$f"
    fi
  done < <(getcap -r / 2>/dev/null)
}

_scan_procs() {
  local pid exe args comm why f
  while read -r pid comm args; do
    [ -n "$pid" ] || continue
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null) || continue
    why=""
    case "$exe" in
      *" (deleted)") why="its executable was deleted from disk" ;;
      /tmp/*|/var/tmp/*|/dev/shm/*) why="it runs from a temp directory" ;;
      */.*) case "$exe" in /home/*|/root/*|/snap/*) ;; *) why="it runs from a hidden directory" ;; esac ;;
    esac
    if [ -z "$why" ] && printf '%s' "$args" | grep -Eq "$RE_STRONG"; then why="its command line has reverse-shell syntax"; fi
    if [ -z "$why" ]; then
      case "$comm" in
        nc|ncat|netcat|nc.traditional|nc.openbsd|socat) printf '%s' "$args" | grep -Eq '[[:space:]]-[a-zA-Z]*l|listen' && why="a netcat/socat listener" ;;
      esac
    fi
    [ -n "$why" ] || continue
    is_scoring_path "${exe% (deleted)}" && continue
    emit proc.suspicious "$exe|$args" "Process $pid ($comm): $why" "pid $pid  exe $exe
args: $args
user: $(ps -o user= -p "$pid" 2>/dev/null)   unit: $(ps -o unit= -p "$pid" 2>/dev/null)" "${exe% (deleted)}"
  done < <(ps -eo pid=,comm=,args= 2>/dev/null)

  for f in /root/.bash_history /home/*/.bash_history; do
    [ -f "$f" ] && [ ! -L "$f" ] && [ -s "$f" ] || continue
    if grep -Eiq 'password|passwd |Authorization: Bearer|api[_-]?key|token|secret|mysql .*-p|sshpass' "$f" 2>/dev/null; then
      emit hist.sensitive "$f" "Shell history $f contains credentials or tokens" \
        "$(grep -Ein 'password|Authorization: Bearer|api[_-]?key|token|secret|mysql .*-p|sshpass' "$f" | sed -n '1,8p' | cut -c1-160)" "$f"
    fi
  done
}

# _scan_initd: legacy SysV scripts. Presence of a service script (e.g. vsftpd)
# is reported for README review only; the services module decides.
_scan_initd() {
  local f b p sum want link target k cat
  local -A conf_md5=() pkg_svc=()
  while IFS='|' read -r k p; do [ -n "$p" ] && pkg_svc[$p]=$k; done < <(printf '%s\n' "$SERVICE_DB" | awk -F'|' '{ n = split($4, a, ","); for (i = 1; i <= n; i++) print $1 "|" a[i] }')
  while read -r f sum; do
    case "$f" in /etc/init.d/?*) conf_md5[$f]=$sum ;; esac
  done < <(dpkg-query -W -f='${Conffiles}\n' 2>/dev/null | awk 'NF >= 2 { print $1, $2 }')
  for f in /etc/init.d/*; do
    [ -f "$f" ] || continue
    b=${f##*/}
    case "$b" in README|.depend.*|skeleton) continue ;; esac
    is_scoring_path "$f" && continue
    if [ -L "$f" ]; then inv persistence "init.d entry is a symlink: $f -> $(readlink -- "$f")"; fi
    if ! is_owned "$f"; then
      _cmd_class "$(grep -vE '^[[:space:]]*#' "$f" 2>/dev/null)"
      EMIT_CLASS=${CLS:-suspicious} emit initd.unowned "$f" "Non-packaged init script: $f (enabled: $(systemctl is-enabled "$b" 2>/dev/null || echo unknown))" \
        "$(grep -vE '^[[:space:]]*(#|$)' "$f" | sed -n '1,20p')" daemon-reload "$f"
      _emit_payloads "$(grep -vE '^[[:space:]]*#' "$f" 2>/dev/null)" "init script $f"
      continue
    fi
    p=$(pkg_of "$f")
    want=${conf_md5[$f]:-}
    if [ -n "$want" ] && [ "$want" != "obsolete" ] && [ -n "$p" ]; then
      sum=$(md5sum -- "$f" 2>/dev/null | cut -d' ' -f1)
      if [ -n "$sum" ] && [ "$sum" != "$want" ]; then
        _cmd_class "$(grep -vE '^[[:space:]]*#' "$f" 2>/dev/null)"
        EMIT_CLASS=${CLS:-suspicious} emit initd.modified "$f" "Init script $f differs from the copy '$p' shipped" \
          "md5 now $sum, packaged $want
compare: apt-get download $p && dpkg-deb -x ${p}_*.deb /tmp/x && diff /tmp/x$f $f
$(grep -nE "$RE_STRONG|$RE_WEAK" "$f" 2>/dev/null | sed -n '1,8p')" "$p" "$f"
        _emit_payloads "$(grep -vE '^[[:space:]]*#' "$f" 2>/dev/null)" "init script $f"
      fi
    fi
    k=""
    if [ -n "$p" ]; then k=${pkg_svc[$p]:-}; fi
    if [ -n "$k" ]; then
      cat=$(svc_field "$k" 6)
      inv persistence "init script $f belongs to service '$k' ($cat; README-required: $(svc_required "$k" && echo yes || echo no)); the services module decides what to do with it"
    fi
  done
  while IFS= read -r link; do
    target=$(readlink -f -- "$link" 2>/dev/null)
    case "$target" in
      /etc/init.d/*) is_owned "$target" && continue ;;
      /dev/null) continue ;;
    esac
    emit initd.rc_link "$link" "SysV start link $link points to ${target:-nothing}" "$(ls -l -- "$link")"
  done < <(find /etc/rc0.d /etc/rc1.d /etc/rc2.d /etc/rc3.d /etc/rc4.d /etc/rc5.d /etc/rc6.d /etc/rcS.d -maxdepth 1 -type l 2>/dev/null)
}

mod_persistence_detect() {
  _scan_cron
  _scan_initd
  _scan_units
  _scan_shell_startup
  _scan_path_and_loader
  _scan_grub
  _scan_suid_caps
  _scan_procs
}

# ------------------------------ fixers ---------------------------------------

fxm_cap_remove() {
  local f=$1 old
  fx_begin || return $?
  [ -f "$f" ] || return 3
  is_scoring_path "$f" && return 1
  old=$(getcap -- "$f" 2>/dev/null); old=${old##* }
  [ -n "$old" ] || return 3
  run setcap -r "$f" || return 1
  jr_add "removed capabilities '$old' from $f" setcap "$f" "$old"
}

# fxm_proc_kill EXE: terminate every process whose executable is EXE
fxm_proc_kill() {
  local exe=$1 p cur n=0
  fx_begin || return $?
  is_scoring_path "$exe" && return 1
  for p in /proc/[0-9]*; do
    cur=$(readlink "$p/exe" 2>/dev/null) || continue
    if [ "${cur% (deleted)}" = "$exe" ]; then
      run kill -TERM "${p#/proc/}" 2>/dev/null && n=$((n + 1))
    fi
  done
  [ "$n" -gt 0 ] || return 3
  sleep 2
  for p in /proc/[0-9]*; do
    cur=$(readlink "$p/exe" 2>/dev/null) || continue
    if [ "${cur% (deleted)}" = "$exe" ]; then run kill -KILL "${p#/proc/}" 2>/dev/null; fi
  done
  jr_add "terminated $n process(es) running $exe" manual "killed processes cannot be restarted by rollback"
}

fxm_history_clear() {
  fx_begin || return $?
  fx_truncate "$1" || return $?
  ui_info "the current shell may rewrite its history on exit; close other shells of that user"
}
