# shellcheck shell=bash
# 50_network.sh - firewall (UFW), listening services, required/unrequired
# services, /etc/hosts.
#
# A service is proposed for disabling only when the confirmed README
# configuration does not list it as required. UFW is never reset: rules are
# added or removed one at a time, and the SSH port plus every required
# service port is allowed before the firewall is enabled.

mod_network_applicable() { return 0; }

mod_network_types() {
  deftype ufw.missing            policy     2 low  services fx_pkg_install        manual  "Install ufw"
  deftype ufw.inactive           policy     2 med  services fxm_ufw_enable        auto    "Allow SSH and required-service ports, set default deny incoming, enable UFW"
  deftype ufw.default_incoming   policy     2 med  services fxm_ufw_default       auto    "Set the UFW default incoming policy to deny"
  deftype ufw.logging            policy     4 low  none     fxm_ufw_logging       auto    "Turn UFW logging on"
  deftype ufw.suspicious_rule    suspicious 2 med  services fxm_ufw_delete_rule   auto    "Delete this one UFW rule (re-added by rollback)"
  deftype svc.required_down      policy     2 low  services fxm_service_enable    auto    "Unmask, enable and start the README-required service"
  deftype svc.insecure           policy     2 med  services fxm_service_remove    partial "Disable the legacy/insecure service and purge its packages"
  deftype svc.unrequired         policy     2 med  services fxm_service_disable   auto    "Stop and disable the service that the README does not list as required (packages kept)"
  deftype net.unexpected_listener suspicious 4 med none     none                  none    "Unidentified program listening on the network: find what starts it (see persistence findings)"
  deftype net.interpreter_listener suspicious 4 med none    none                  none    "A script interpreter or netcat-style tool is listening on the network (typical of a planted backdoor): identify the script and what starts it ('cpkit forensics ports')"
  deftype net.hosts_entry        suspicious 4 low  none     fx_remove_line        auto    "Remove this /etc/hosts entry"
}

_svc_state() {   # KEY -> SVS (text), SV_ACTIVE, SV_ENABLED, SV_UNITS (existing units)
  local u en ac
  SVS=""; SV_ACTIVE=0; SV_ENABLED=0; SV_UNITS=()
  for u in $(svc_field "$1" 3 | tr ',' ' '); do
    [ "$u" = "-" ] && continue
    en=$(systemctl is-enabled "$u" 2>/dev/null); ac=$(systemctl is-active "$u" 2>/dev/null)
    [ -n "$en" ] || [ "$ac" = "active" ] || continue
    case "$en" in not-found|"") [ "$ac" = "active" ] || continue ;; esac
    SV_UNITS+=("$u")
    SVS+="$u($en/$ac) "
    [ "$ac" = "active" ] && SV_ACTIVE=1
    case "$en" in enabled|enabled-runtime) SV_ENABLED=1 ;; esac
  done
}

mod_network_detect() {
  local st k cat rule words first p ports sshp line n body host proc addr port req pid
  local -a w

  # ---- UFW ----
  if ! have ufw; then
    emit ufw.missing ufw "UFW is not installed" "command 'ufw' not found" ufw
  else
    st=$(ufw status verbose 2>/dev/null)
    if ! printf '%s\n' "$st" | grep -q '^Status: active'; then
      emit ufw.inactive ufw "UFW firewall is not active" "$(printf '%s\n' "$st" | sed -n '1,5p')"
    else
      if ! printf '%s\n' "$st" | grep -Eq '^Default: (deny|reject) \(incoming\)'; then
        emit ufw.default_incoming in "UFW default incoming policy is not deny" "$(printf '%s\n' "$st" | grep '^Default:')"
      fi
      if printf '%s\n' "$st" | grep -q '^Logging: off'; then
        emit ufw.logging log "UFW logging is off" "$(printf '%s\n' "$st" | grep '^Logging:')"
      fi
    fi
    sshp=" $(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }' | tr '\n' ' ')"
    ports=" $(required_ports | sed 's|/.*||' | tr '\n' ' ')"
    while IFS= read -r rule; do
      case "$rule" in "ufw "*) ;; *) continue ;; esac
      words=${rule#ufw }
      read -r -a w <<< "$words"
      first=${w[0]:-}
      case "$first" in allow|limit) ;; *) inv network "ufw rule: $rule"; continue ;; esac
      if [[ $words =~ from\ ([0-9a-fA-F:.]+(/[0-9]+)?) ]]; then
        host=${BASH_REMATCH[1]}
        case "$host" in
          127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|::1|fe80:*|fd*) inv network "ufw rule (private source): $rule" ;;
          *) emit ufw.suspicious_rule "$words" "UFW rule admits a specific outside network: $words" "$rule" "${w[@]}" ;;
        esac
        continue
      fi
      p=$(printf '%s' "$words" | grep -oE '(^| )[0-9]+(/(tcp|udp))?( |$)' | head -n 1 | tr -d ' ' | sed 's|/.*||')
      if [ -n "$p" ] && [[ $sshp$ports != *" $p "* ]] && gate_ok services; then
        EMIT_CLASS=policy EMIT_TIER=4 emit ufw.suspicious_rule "$words" "UFW allows port $p, which no required service uses" \
          "$rule
listener on that port: $(ss -H -tuln 2>/dev/null | awk -v p=":$p" '$5 ~ p"$" { print $1, $5 }' | tr '\n' ';')" "${w[@]}"
      else
        inv network "ufw rule: $rule"
      fi
    done < <(ufw show added 2>/dev/null)
  fi
  if have nft; then inv network "nftables ruleset lines: $(nft list ruleset 2>/dev/null | wc -l | tr -d ' ')"; fi
  if have iptables; then inv network "iptables rules outside ufw chains: $(iptables -S 2>/dev/null | grep -vc 'ufw')"; fi

  # ---- services ----
  if gate_ok services; then
    while IFS= read -r k; do
      cat=$(svc_field "$k" 6)
      _svc_state "$k"
      if svc_required "$k"; then
        if [ "${#SV_UNITS[@]}" -eq 0 ] && ! svc_installed "$k"; then
          inv network "REQUIRED service '$k' is not installed: install it by hand (package: $(svc_field "$k" 4 | cut -d, -f1))"
        elif [ "$SV_ACTIVE" = "0" ] || [ "$SV_ENABLED" = "0" ]; then
          emit svc.required_down "$k" "README-required service '$k' is not running or not enabled" "${SVS:-no unit state}" "$k"
        fi
        continue
      fi
      svc_installed "$k" || [ "${#SV_UNITS[@]}" -gt 0 ] || continue
      case "$cat" in
        insecure)
          emit svc.insecure "$k" "Legacy/insecure service '$k' is installed and not required by the README" "units: ${SVS:-none}  packages: $(svc_field "$k" 4)" "$k" ;;
        server)
          if [ "$SV_ACTIVE" = "1" ] || [ "$SV_ENABLED" = "1" ]; then
            emit svc.unrequired "$k" "Service '$k' is running/enabled but the README does not list it as required" "$SVS" "$k"
          else
            inv network "service '$k' installed but stopped and disabled"
          fi ;;
        default)
          if [ "$SV_ACTIVE" = "1" ] || [ "$SV_ENABLED" = "1" ]; then
            EMIT_TIER=3 EMIT_RISK=low emit svc.unrequired "$k" "Desktop-default service '$k' is running and not required by the README" "$SVS" "$k"
          fi ;;
      esac
    done < <(svc_keys)
  else
    inv network "required-services list is not confirmed: service enable/disable findings are suppressed"
  fi

  # ---- listeners ----
  while read -r proto _st _rq _sq addr _peer proc; do
    [ -n "$addr" ] || continue
    port=${addr##*:}; host=${addr%:*}
    inv network "listening: $proto $addr $proc"
    case "$host" in 127.*|"[::1]"|localhost) continue ;; esac
    pid=$(printf '%s' "$proc" | grep -oE 'pid=[0-9]+' | head -n 1 | cut -d= -f2)
    [ -n "$pid" ] || continue
    body=$(readlink "/proc/$pid/exe" 2>/dev/null)
    case "${body##*/}" in
      python*|perl*|ruby*|php*|node|nodejs|lua*|bash|sh|dash|zsh|busybox|nc|nc.*|ncat|netcat|socat|tclsh*|java)
        # packaged interpreters pass the ownership test below, so judge them by role
        emit net.interpreter_listener "$proto|$port|$body" "${body##*/} listens on $proto port $port (unclassified: confirm against the README)" \
          "$proto $addr $proc
exe: $body   user: $(ps -o user= -p "$pid" 2>/dev/null)   unit: $(ps -o unit= -p "$pid" 2>/dev/null)
cmd: $(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-200)
cwd: $(readlink "/proc/$pid/cwd" 2>/dev/null)"
        continue ;;
    esac
    if [ -n "$body" ] && ! is_owned "${body% (deleted)}"; then
      emit net.unexpected_listener "$proto|$port|$body" "Non-packaged program listening on $proto port $port: $body" \
        "$proto $addr $proc
exe: $body   unit: $(ps -o unit= -p "$pid" 2>/dev/null)
cmd: $(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-200)"
    fi
  done < <(ss -H -tulpn 2>/dev/null)

  # ---- /etc/hosts ----
  req=$(hostname 2>/dev/null)
  while IFS= read -r line; do
    n=${line%%:*}; body=${line#*:}
    case "$(printf '%s' "$body" | tr -s '[:space:]' ' ' | sed 's/^ //')" in
      "127.0.0.1 localhost"*|"127.0.1.1 "*|"::1 "*|"ff02::"*|"fe00::"*|"ff00::"*) continue ;;
    esac
    if printf '%s' "$body" | grep -Eiq 'debian\.org|ubuntu\.com|google|microsoft|github|mozilla|security'; then
      emit_line net.hosts_entry "/etc/hosts redirects a well-known name: $body" /etc/hosts "$n" "$body"
    else
      EMIT_CLASS=policy emit_line net.hosts_entry "/etc/hosts has a non-default entry: $body" /etc/hosts "$n" "$body" "hostname: $req"
    fi
  done < <(active_lines /etc/hosts)
  inv network "resolv.conf: $(grep -E '^nameserver' /etc/resolv.conf 2>/dev/null | tr '\n' ';')"
}

# ------------------------------ fixers ---------------------------------------

_ufw_allow() {   # SPEC e.g. 22/tcp
  if ufw status 2>/dev/null | grep -Eq "^$1[[:space:]]+ALLOW"; then return 0; fi
  run ufw allow "$1" >/dev/null || return 1
  jr_add "ufw allow $1" ufw_delete allow "$1"
}

fxm_ufw_enable() {
  local p old
  fx_begin || return $?
  have ufw || { ui_err "ufw is not installed"; return 1; }
  bk_file /etc/ufw || { ui_err "could not back up /etc/ufw; firewall not changed"; return 1; }
  if have sshd; then
    for p in $(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }'); do
      _ufw_allow "$p/tcp" || { ui_err "could not allow SSH port $p; firewall NOT enabled"; return 1; }
    done
  fi
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    _ufw_allow "$p" || ui_warn "could not allow required port $p"
  done < <(required_ports)
  old=$(ufw status verbose 2>/dev/null | sed -n 's/^Default: \([a-z]*\) (incoming).*/\1/p')
  run ufw default deny incoming >/dev/null || return 1
  [ -z "$old" ] || [ "$old" = "deny" ] || jr_add "ufw default incoming: $old -> deny" ufw default "$old" incoming
  run ufw default allow outgoing >/dev/null
  jr_add "enabled ufw" ufw_disable
  if ! run ufw --force enable >/dev/null; then ui_err "ufw enable failed"; return 1; fi
  run systemctl enable ufw >/dev/null 2>&1
  ufw status verbose | sed 's/^/    /'
  ui_info "confirm from another terminal that required services are still reachable"
  return 0
}

fxm_ufw_default() {
  local old p
  fx_begin || return $?
  old=$(ufw status verbose 2>/dev/null | sed -n 's/^Default: \([a-z]*\) (incoming).*/\1/p')
  [ "$old" = "deny" ] && return 0
  if have sshd; then
    for p in $(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }'); do _ufw_allow "$p/tcp" || return 1; done
  fi
  run ufw default deny incoming >/dev/null || return 1
  jr_add "ufw default incoming: ${old:-allow} -> deny" ufw default "${old:-allow}" incoming
}

fxm_ufw_logging() {
  fx_begin || return $?
  run ufw logging on >/dev/null || return 1
  jr_add "ufw logging on" ufw logging off
}

# fxm_ufw_delete_rule WORDS...  (the rule exactly as 'ufw show added' printed it, without 'ufw')
fxm_ufw_delete_rule() {
  fx_begin || return $?
  case "${1:-}" in allow|limit|deny|reject) ;; *) ui_err "unexpected rule: $*"; return 1 ;; esac
  if ! ufw show added 2>/dev/null | grep -Fxq -- "ufw $*"; then return 3; fi
  run ufw --force delete "$@" >/dev/null || return 1
  jr_add "deleted ufw rule: $*" ufw "$@"
}

fxm_service_enable() {
  local k=$1 u ok=0
  fx_begin || return $?
  svc_known "$k" || return 1
  for u in $(svc_field "$k" 3 | tr ',' ' '); do
    [ "$u" = "-" ] && continue
    case "$u" in *.socket) continue ;; esac
    systemctl cat "$u" >/dev/null 2>&1 || continue
    fx_unit_enable "$u" && ok=1
  done
  if [ "$ok" = "0" ]; then ui_err "no unit of '$k' could be started; see 'systemctl status' and the persistence findings (something may be stopping it)"; return 1; fi
  return 0
}

fxm_service_disable() {
  local k=$1 u n=0
  fx_begin || return $?
  svc_known "$k" || return 1
  if svc_required "$k"; then ui_err "'$k' is README-required; not disabling"; return 1; fi
  if [ "$k" = "ssh" ]; then
    ui_warn "Disabling SSH ends remote administration of this machine. Current logins:"
    who 2>/dev/null | sed 's/^/      /'
    ask_yn "  You are NOT relying on SSH to reach this machine, and the README does not require it?" n || return 1
  fi
  for u in $(svc_field "$k" 3 | tr ',' ' '); do
    [ "$u" = "-" ] && continue
    systemctl cat "$u" >/dev/null 2>&1 || continue
    fx_unit_disable "$u" && n=$((n + 1))
  done
  [ "$n" -gt 0 ] || return 3
  return 0
}

fxm_service_remove() {
  local k=$1 p rc
  fx_begin || return $?
  svc_known "$k" || return 1
  if svc_required "$k"; then ui_err "'$k' is README-required; not removing"; return 1; fi
  fxm_service_disable "$k"
  for p in $(svc_field "$k" 4 | tr ',' ' '); do
    [ "$p" = "-" ] && continue
    pkg_installed "$p" || continue
    fx_pkg_purge "$p"
    rc=$?
    [ "$rc" -eq 0 ] || [ "$rc" -eq 3 ] || return "$rc"
  done
  return 0
}
