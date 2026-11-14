# shellcheck shell=bash
# 80_system.sh - sensitive file permissions, world-writable paths, kernel
# (sysctl) settings, auditing and logging, display-manager login settings.

# path|max mode|owner|group|tier   ("-" = do not check)
PERM_TABLE='/etc/passwd|644|root|root|3
/etc/group|644|root|root|3
/etc/shadow|640|root|shadow|2
/etc/gshadow|640|root|shadow|3
/etc/passwd-|644|root|-|4
/etc/shadow-|640|root|-|4
/etc/sudoers|440|root|root|4
/etc/ssh/sshd_config|644|root|root|4
/etc/crontab|644|root|root|4
/etc/login.defs|644|root|root|4
/etc/security/opasswd|600|root|root|4
/etc/fstab|644|root|root|4
/etc/hosts|644|root|root|4
/boot/grub/grub.cfg|644|root|root|4
/root|700|root|root|4
/var/log/auth.log|640|-|-|4'

# key|want|compare (eq | ge)|tier
SYSCTL_TABLE='net.ipv4.ip_forward|0|eq|2
fs.suid_dumpable|0|eq|2
net.ipv4.conf.all.accept_source_route|0|eq|2
net.ipv4.conf.default.accept_source_route|0|eq|2
net.ipv4.tcp_syncookies|1|eq|3
kernel.randomize_va_space|2|eq|3
net.ipv4.conf.all.accept_redirects|0|eq|3
net.ipv4.conf.default.accept_redirects|0|eq|3
net.ipv4.conf.all.send_redirects|0|eq|3
net.ipv4.conf.default.send_redirects|0|eq|4
net.ipv4.conf.all.rp_filter|1|ge|3
net.ipv4.conf.all.log_martians|1|eq|3
net.ipv4.icmp_echo_ignore_broadcasts|1|eq|3
net.ipv6.conf.all.accept_redirects|0|eq|3
net.ipv6.conf.default.accept_redirects|0|eq|4
net.ipv6.conf.all.forwarding|0|eq|4
net.ipv4.conf.all.secure_redirects|0|eq|4
net.ipv4.icmp_ignore_bogus_error_responses|1|eq|4
kernel.dmesg_restrict|1|eq|4
kernel.kptr_restrict|1|ge|4
kernel.yama.ptrace_scope|1|ge|4
fs.protected_hardlinks|1|eq|4
fs.protected_symlinks|1|eq|4'

mod_system_applicable() { return 0; }

mod_system_types() {
  deftype perm.sensitive       policy     2 low  none  fx_chmod            auto    "Set the standard mode and owner on the sensitive file"
  deftype perm.world_writable  policy     4 low  none  fx_chmod            auto    "Remove world-write permission (or add the sticky bit on a shared directory)"
  deftype perm.tmp_exec        suspicious 2 low  none  fx_chmod            auto    "Remove execute permission from the file in a temp directory"
  deftype sysctl.setting       policy     2 low  none  fxm_sysctl_set      auto    "Set the kernel parameter in the sysctl files and at runtime"
  deftype sysctl.forward_docker policy    4 high none  none                none    "IP forwarding is on and Docker is present: Docker needs it; decide from the README"
  deftype audit.auditd         policy     2 low  none  fxm_auditd_enable   partial "Install auditd and enable it"
  deftype log.unit             policy     2 low  none  fx_unit_enable      auto    "Enable and start the logging/rotation unit"
  deftype sys.apparmor         policy     4 low  none  fx_unit_enable      auto    "Enable AppArmor"
  deftype sys.ctrlaltdel       policy     4 low  none  fx_unit_disable     auto    "Mask ctrl-alt-del.target so the key combination cannot reboot the machine"
  deftype dm.guest             policy     3 low  none  fx_kv               auto    "Set allow-guest=false in lightdm.conf"
  deftype dm.autologin         suspicious 3 med  users fx_comment_line     auto    "Comment out the automatic-login line (keep it only if the README asks for automatic login)"
  deftype dm.lightdm_setting   policy     3 low  none  fx_kv               auto    "Set the LightDM greeter/seat option in [Seat:*] of /etc/lightdm/lightdm.conf (read last, so it wins)"
  deftype dm.gdm_setting       policy     3 low  none  fx_kv               auto    "Set the GDM3 option in its section; it takes effect after 'dpkg-reconfigure gdm3' and a reboot (not run automatically)"
}

# _dm_active -> DM_ACTIVE: the display manager this system starts (basename), or ""
_dm_active() {
  local t=""
  DM_ACTIVE=""
  if [ -r /etc/X11/default-display-manager ]; then t=$(head -n 1 /etc/X11/default-display-manager 2>/dev/null); DM_ACTIVE=${t##*/}; fi
  if [ -z "$DM_ACTIVE" ]; then
    t=$(readlink -f /etc/systemd/system/display-manager.service 2>/dev/null)
    t=${t##*/}; DM_ACTIVE=${t%.service}
  fi
  case "$DM_ACTIVE" in gdm) DM_ACTIVE=gdm3 ;; esac
}

# _ini_get SECTIONS KEY FILE...: last active value of KEY inside any of the
# '|'-separated SECTIONS, reading FILEs in the order given (later wins).
# Missing files are skipped. Prints nothing when the key is never set.
_ini_get() {
  local secs=$1 key=$2 f
  local -a files=()
  shift 2
  for f in "$@"; do [ -f "$f" ] && [ -r "$f" ] && files+=("$f"); done
  [ "${#files[@]}" -gt 0 ] || return 0
  awk -v secs="$secs" -v key="$key" '
    BEGIN { n = split(tolower(secs), S, "|"); for (i = 1; i <= n; i++) want["[" S[i] "]"] = 1; lk = tolower(key) }
    FNR == 1 { insec = 0 }
    { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) }
    substr(t, 1, 1) == "[" { insec = (tolower(t) in want); next }
    t == "" || t ~ /^[#;]/ { next }
    insec && index(t, "=") {
      k = substr(t, 1, index(t, "=") - 1); sub(/[ \t]+$/, "", k)
      if (tolower(k) == lk) { v = substr(t, index(t, "=") + 1); sub(/^[ \t]+/, "", v); val = v; found = 1 }
    }
    END { if (found) print val }' "${files[@]}"
}

# LightDM reads these in order; /etc/lightdm/lightdm.conf is read last and wins.
_lightdm_files() {
  ls -1 /usr/share/lightdm/lightdm.conf.d/*.conf /usr/local/share/lightdm/lightdm.conf.d/*.conf \
        /etc/xdg/lightdm/lightdm.conf.d/*.conf /etc/lightdm/lightdm.conf.d/*.conf 2>/dev/null
  [ -f /etc/lightdm/lightdm.conf ] && printf '%s\n' /etc/lightdm/lightdm.conf
}

_scan_display_manager() {
  local v f n line body who gdm=0 ldm=0 lc=/etc/lightdm/lightdm.conf dc=/etc/gdm3/daemon.conf gc=/etc/gdm3/greeter.dconf-defaults
  local -a lfiles=()
  _dm_active
  inv system "display manager: active='${DM_ACTIVE:-unknown}'  installed: gdm3=$(pkg_installed gdm3 && echo yes || echo no) lightdm=$(pkg_installed lightdm && echo yes || echo no) sddm=$(pkg_installed sddm && echo yes || echo no)"
  # Only the display manager that actually runs is checked and changed; an
  # installed-but-unused one is reported, never edited.
  case "$DM_ACTIVE" in
    gdm3) gdm=1 ;;
    lightdm) ldm=1 ;;
    "") pkg_installed gdm3 && ! pkg_installed lightdm && gdm=1
        pkg_installed lightdm && ! pkg_installed gdm3 && ldm=1 ;;
  esac
  if pkg_installed gdm3 && [ "$gdm" = "0" ]; then inv system "gdm3 is installed but not the active display manager: its settings are not checked or changed"; fi
  if pkg_installed lightdm && [ "$ldm" = "0" ]; then inv system "lightdm is installed but not the active display manager: its settings are not checked or changed"; fi
  if [ -z "$DM_ACTIVE" ] && pkg_installed gdm3 && pkg_installed lightdm; then
    inv system "both gdm3 and lightdm are installed and the active one could not be determined: display-manager checks skipped (see /etc/X11/default-display-manager)"
  fi

  if [ "$ldm" = "1" ]; then
    mapfile -t lfiles < <(_lightdm_files)
    v=$(_ini_get 'Seat:*|SeatDefaults' allow-guest "${lfiles[@]}")
    if [ "$v" != "false" ]; then
      emit dm.guest lightdm "LightDM guest sessions are not explicitly disabled (allow-guest=${v:-unset})" "allow-guest=${v:-unset} (effective, after reading: ${lfiles[*]:-no files})" "$lc" eq allow-guest false "[Seat:*]"
    fi
    v=$(_ini_get 'Seat:*|SeatDefaults' greeter-hide-users "${lfiles[@]}")
    if [ "$v" != "true" ]; then
      emit dm.lightdm_setting greeter-hide-users "LightDM login screen lists user names (greeter-hide-users=${v:-unset})" "greeter-hide-users=${v:-unset}" "$lc" eq greeter-hide-users true "[Seat:*]"
      v=$(_ini_get 'Seat:*|SeatDefaults' greeter-show-manual-login "${lfiles[@]}")
      if [ "$v" != "true" ]; then
        EMIT_TIER=4 emit dm.lightdm_setting greeter-show-manual-login "LightDM has no manual login field (needed once the user list is hidden; greeter-show-manual-login=${v:-unset})" "greeter-show-manual-login=${v:-unset}" "$lc" eq greeter-show-manual-login true "[Seat:*]"
      fi
    fi
    v=$(_ini_get 'Seat:*|SeatDefaults' autologin-guest "${lfiles[@]}")
    if [ "$v" = "true" ]; then
      EMIT_CLASS=suspicious emit dm.lightdm_setting autologin-guest "LightDM logs in a guest session automatically (autologin-guest=true)" "autologin-guest=true" "$lc" eq autologin-guest false "[Seat:*]"
    fi
    for f in "${lfiles[@]}"; do
      while IFS= read -r line; do
        n=${line%%:*}; body=${line#*:}
        who=$(printf '%s' "${body#*=}" | tr -d ' \t\r')
        [ -n "$who" ] || continue
        if is_authorized "$who"; then
          EMIT_CLASS=policy EMIT_TIER=4 emit_line dm.autologin "LightDM logs '$who' in automatically (authorized account; keep only if the README asks)" "$f" "$n" "$body"
        else
          emit_line dm.autologin "LightDM logs '$who' in automatically, and '$who' is not README-authorized" "$f" "$n" "$body"
        fi
      done < <(grep -nE '^[[:space:]]*autologin-user[[:space:]]*=' "$f" 2>/dev/null)
    done
  fi

  if [ "$gdm" = "1" ]; then
    for v in AutomaticLoginEnable TimedLoginEnable; do
      who=$(_ini_get daemon "${v%Enable}" "$dc")
      case "$(_ini_get daemon "$v" "$dc" | tr 'A-Z' 'a-z')" in
        true|1|yes)
          EMIT_CLASS=suspicious EMIT_RISK=med emit dm.gdm_setting "$v" "GDM3 $v is on (account: ${who:-unset})" \
            "$dc [daemon]: $v=true  ${v%Enable}=${who:-unset}" "$dc" eq "$v" false "[daemon]" ;;
        false|0|no) ;;
        *) [ "$v" = "AutomaticLoginEnable" ] && emit dm.gdm_setting "$v" "GDM3 $v is not explicitly set to false (the training reference sets it)" \
             "$dc [daemon]: $v unset (GDM default is off)" "$dc" eq "$v" false "[daemon]" ;;
      esac
    done
    if [ -f "$gc" ]; then
      for v in disable-user-list disable-restart-buttons; do
        if [ "$(_ini_get org/gnome/login-screen "$v" "$gc")" != "true" ]; then
          emit dm.gdm_setting "$v" "GDM3 login screen: $v is not true" "$gc [org/gnome/login-screen]: $v=$(_ini_get org/gnome/login-screen "$v" "$gc")" \
            "$gc" eq "$v" true "[org/gnome/login-screen]"
        fi
      done
    else
      inv system "gdm3 is active but $gc does not exist"
    fi
    if ls /etc/dconf/db/gdm.d/* >/dev/null 2>&1; then
      inv system "dconf overrides for GDM exist in /etc/dconf/db/gdm.d (they can override greeter.dconf-defaults): $(ls -1 /etc/dconf/db/gdm.d | tr '\n' ' ')"
    fi
  fi

  if pkg_installed sddm && [ -f /etc/sddm.conf ]; then
    v=$(_ini_get Autologin User /etc/sddm.conf)
    if [ -n "$v" ]; then inv system "sddm automatic login for '$v' in /etc/sddm.conf (not changed automatically)"; fi
  fi
}

_sysctl_conf_val() {   # KEY -> last value set in any sysctl file
  cat /etc/sysctl.d/*.conf /etc/sysctl.conf 2>/dev/null \
    | awk -F= -v k="$1" '{ key = $1; gsub(/[ \t]/, "", key); if (key == k) { v = $2; gsub(/[ \t]/, "", v); val = v } } END { print val }'
}

mod_system_detect() {
  local path max owner group tier cur co cg bad key want cmp rt cf f n=0 docker=0 v line body who
  while IFS='|' read -r path max owner group tier; do
    [ -e "$path" ] || continue
    cur=$(stat -c '%a' -- "$path"); co=$(stat -c '%U' -- "$path"); cg=$(stat -c '%G' -- "$path")
    bad=""
    if [ $(( 0$cur & ~0$max & 07777 )) -ne 0 ]; then bad="mode $cur exceeds $max"; fi
    if [ "$owner" != "-" ] && [ "$co" != "$owner" ]; then bad="${bad:+$bad; }owner is $co"; fi
    if [ "$group" != "-" ] && [ "$cg" != "$group" ]; then bad="${bad:+$bad; }group is $cg"; fi
    [ -n "$bad" ] || continue
    [ "$owner" = "-" ] && owner=$co
    [ "$group" = "-" ] && group=$cg
    EMIT_TIER=$tier emit perm.sensitive "$path" "$path: $bad" "$(ls -ld -- "$path")" "$path" "$max" "$owner" "$group"
  done <<< "$PERM_TABLE"

  for f in /tmp /var/tmp; do
    [ -d "$f" ] || continue
    cur=$(stat -c '%a' -- "$f")
    if [ "$cur" != "1777" ]; then
      EMIT_TIER=2 emit perm.world_writable "$f" "$f has mode $cur (should be 1777, sticky)" "$(ls -ld -- "$f")" "$f" 1777
    fi
  done
  while IFS= read -r f; do
    emit perm.tmp_exec "$f" "Executable file in a temp directory: $f" "$(ls -l -- "$f")
$(head -c 200 -- "$f" | tr -cd '[:print:]\n' | sed -n '1,4p')" "$f" a-x
  done < <(find /tmp /var/tmp /dev/shm -maxdepth 2 -type f -perm /111 2>/dev/null | head -n 50)

  if [ "${CPKIT_FAST:-0}" != "1" ]; then
    while IFS= read -r f; do
      n=$((n + 1)); [ "$n" -le 100 ] || { inv system "more than 100 world-writable files; listing truncated"; break; }
      is_scoring_path "$f" && continue
      emit perm.world_writable "$f" "World-writable file: $f" "$(ls -l -- "$f")" "$f" o-w
    done < <(find /etc /usr /boot /opt /srv /var/www -xdev -type f -perm -0002 2>/dev/null)
    while IFS= read -r f; do
      emit perm.world_writable "$f" "World-writable directory without the sticky bit: $f" "$(ls -ld -- "$f")" "$f" +t
    done < <(find /etc /usr /opt /srv /var /home -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | head -n 50)
  fi

  if have docker || pkg_installed docker.io || pkg_installed docker-ce; then docker=1; fi
  while IFS='|' read -r key want cmp tier; do
    [ -n "$key" ] || continue
    rt=$(sysctl -n "$key" 2>/dev/null)
    [ -n "$rt" ] || continue
    cf=$(_sysctl_conf_val "$key")
    bad=0
    case "$cmp" in
      eq) [ "$rt" = "$want" ] || bad=1; [ -z "$cf" ] || [ "$cf" = "$want" ] || bad=1 ;;
      ge) [ "$rt" -ge "$want" ] 2>/dev/null || bad=1
          if [ -n "$cf" ] && ! [ "$cf" -ge "$want" ] 2>/dev/null; then bad=1; fi ;;
    esac
    [ "$bad" = "1" ] || continue
    case "$key" in
      net.ipv4.ip_forward|net.ipv6.conf.all.forwarding)
        if [ "$docker" = "1" ]; then
          emit sysctl.forward_docker "$key" "$key is $rt and Docker is installed (Docker networking needs forwarding)" "runtime: $rt   config files: ${cf:-not set}"
          continue
        fi ;;
    esac
    EMIT_TIER=$tier emit sysctl.setting "$key" "sysctl $key is $rt (want $want)" "runtime: $rt   config files: ${cf:-not set}" "$key" "$want"
  done <<< "$SYSCTL_TABLE"

  if ! pkg_installed auditd || [ "$(systemctl is-active auditd 2>/dev/null)" != "active" ]; then
    emit audit.auditd auditd "auditd is not installed or not running" "installed: $(pkg_installed auditd && echo yes || echo no)   active: $(systemctl is-active auditd 2>/dev/null)"
  fi
  if systemctl cat logrotate.timer >/dev/null 2>&1; then
    if [ "$(systemctl is-active logrotate.timer 2>/dev/null)" != "active" ]; then
      emit log.unit logrotate.timer "logrotate.timer is not active" "enabled: $(systemctl is-enabled logrotate.timer 2>/dev/null) active: $(systemctl is-active logrotate.timer 2>/dev/null)" logrotate.timer
    fi
  fi
  if pkg_installed rsyslog && [ "$(systemctl is-active rsyslog 2>/dev/null)" != "active" ]; then
    EMIT_TIER=4 emit log.unit rsyslog "rsyslog is installed but not running" "active: $(systemctl is-active rsyslog 2>/dev/null)" rsyslog.service
  fi
  if [ "$(systemctl is-active systemd-journald 2>/dev/null)" != "active" ]; then
    EMIT_TIER=4 emit log.unit journald "systemd-journald is not running" "active: $(systemctl is-active systemd-journald 2>/dev/null)" systemd-journald.service
  fi
  if pkg_installed apparmor; then
    case "$(systemctl is-enabled apparmor 2>/dev/null)" in
      enabled) ;;
      *) emit sys.apparmor apparmor "AppArmor is installed but not enabled" "enabled: $(systemctl is-enabled apparmor 2>/dev/null)" apparmor.service ;;
    esac
  fi
  if [ "$(systemctl is-enabled ctrl-alt-del.target 2>/dev/null)" != "masked" ]; then
    emit sys.ctrlaltdel cad "Ctrl-Alt-Del can reboot the machine from the console" "ctrl-alt-del.target: $(systemctl is-enabled ctrl-alt-del.target 2>/dev/null)" ctrl-alt-del.target mask
  fi

  _scan_display_manager
  inv system "kernel: $(uname -r)   uptime: $(uptime -p 2>/dev/null)"
}

# fxm_sysctl_set KEY VALUE
fxm_sysctl_set() {
  local key=$1 val=$2 f r old seen=" "
  fx_begin || return $?
  [[ $key =~ ^[a-z0-9_.]+$ ]] && [[ $val =~ ^[0-9]+$ ]] || return 1
  old=$(sysctl -n "$key" 2>/dev/null)
  [ -n "$old" ] || { ui_err "kernel parameter $key does not exist on this system"; return 1; }
  for f in /etc/sysctl.d/*.conf; do
    [ -f "$f" ] || continue
    r=$(readlink -f -- "$f")
    case "$seen" in *" $r "*) continue ;; esac
    seen+="$r "
    [ "$r" = "/etc/sysctl.conf" ] && continue
    if grep -Eq "^[[:space:]]*${key//./\\.}[[:space:]]*=" "$r"; then
      fx_kv "$r" eqsp "$key" "$val" || return 1
    fi
  done
  fx_kv /etc/sysctl.conf eqsp "$key" "$val" || return 1
  if ! run sysctl -w "$key=$val" >/dev/null; then ui_err "sysctl -w $key=$val failed (the file change is kept)"; return 1; fi
  if [ "$old" != "$val" ]; then jr_add "runtime $key: $old -> $val" sysctl_w "$key" "$old"; fi
  return 0
}

fxm_auditd_enable() {
  fx_begin || return $?
  fx_pkg_install auditd || return 1
  fx_unit_enable auditd.service
}
