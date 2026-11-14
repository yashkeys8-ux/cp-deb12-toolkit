# shellcheck shell=bash
# readme.sh - import an externally supplied README into a DRAFT configuration,
# show it for review, and record the operator's confirmation.
#
# The parser never guesses: anything it cannot classify becomes an UNRESOLVED
# line, and a configuration with UNRESOLVED lines cannot be confirmed.
# README password lines are skipped and never stored.

readme_normalize() {
  tr -d '\r' < "$1" \
    | sed -e 's/<br[^>]*>/\n/gI' -e 's/<\/\(p\|li\|h[1-6]\|div\|tr\|pre\|td\)>/\n/gI' -e 's/<[^>]*>//g' \
          -e 's/&nbsp;/ /g; s/&amp;/\&/g; s/&quot;/"/g; s/&ldquo;/"/g; s/&rdquo;/"/g; s/&lt;/</g; s/&gt;/>/g' \
          -e "s/&#39;/'/g; s/&lsquo;/'/g; s/&rsquo;/'/g" \
    | LC_ALL=C sed -e 's/\xe2\x80\x9c/"/g; s/\xe2\x80\x9d/"/g' -e "s/\xe2\x80\x98/'/g; s/\xe2\x80\x99/'/g" \
          -e 's/\xc2\xa0/ /g; s/\xe2\x80\xa2/-/g'
}

# readme_parse README OUT: write a draft configuration
readme_parse() {
  local src=$1 out=$2 raw line lower st="none" name you rest item key words hdr
  local name_re='^([A-Za-z_][A-Za-z0-9_.-]*)[[:space:]]*(\(you\))?$'
  local kw_re='(must|should|ensure|required|require|do not|don.t|only|install|remove|create|allow|disable|enable|prohibit|authorized|not permitted|policy)'
  local -a admins=() users=() services=() notes=() unresolved=() gadds=()
  local youname="" seen_services=0 seen_admins=0 seen_users=0 svc_seen=0

  while IFS= read -r raw || [ -n "$raw" ]; do
    line=$(printf '%s' "$raw" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
    lower=$(printf '%s' "$line" | tr 'A-Z' 'a-z')
    rest=""
    words=$(printf '%s' "$line" | wc -w | tr -d ' ')
    # section headers are short lines; the same words inside a sentence are not headers
    # a list header is either short (<= 3 words) or ends with a colon; this keeps
    # sentences such as "Authorized users must not share passwords" out
    hdr=0
    case "$line" in *:) hdr=1 ;; esac
    if [ "$words" -le 3 ]; then hdr=1; fi
    case "$hdr:$words:$lower" in
      1:[1-6]:*"authorized administrators"*) st=admins; seen_admins=1; continue ;;
      1:[1-6]:*"authorized users"*) st=users; seen_users=1; continue ;;
      [1-9]:*"critical services"*|1[0-2]:*"critical services"*)
        st=services; seen_services=1
        case "$line" in *:*) rest=$(printf '%s' "${line#*:}" | sed -E 's/^[[:space:]]+//') ;; esac
        [ -n "$rest" ] || continue
        line=$rest; lower=$(printf '%s' "$line" | tr 'A-Z' 'a-z')
        ;;
    esac

    if [ "$st" = "admins" ] || [ "$st" = "users" ]; then
      [ -n "$line" ] || continue
      case "$lower" in password*|pass:*|pw:*) continue ;; esac
      if [[ $line =~ $name_re ]]; then
        name=${BASH_REMATCH[1]}; you=${BASH_REMATCH[2]:-}
        if [ "$st" = "admins" ]; then admins+=("$name"); else users+=("$name"); fi
        if [ -n "$you" ]; then
          if [ -n "$youname" ] && [ "$youname" != "$name" ]; then unresolved+=("more than one '(you)' account: $youname and $name"); fi
          youname=$name
        fi
        continue
      fi
      # a multi-word line that is not a name ends the list; a single odd token is reported
      case "$line" in
        *" "*) st=none ;;
        *) unresolved+=("could not read this entry in the $st list: $line"); continue ;;
      esac
    fi

    if [ "$st" = "services" ]; then
      # a blank line after at least one entry ends the list
      if [ -z "$line" ]; then
        if [ "$svc_seen" -gt 0 ]; then st=none; fi
        continue
      fi
      svc_seen=$((svc_seen + 1))
      words=$(printf '%s' "$line" | wc -w | tr -d ' ')
      case "$lower" in none|"(none)"|n/a|"none."|"no critical services"*) continue ;; esac
      if [ "$words" -gt 6 ]; then
        st=none
      else
        while IFS= read -r item; do
          item=$(printf '%s' "$item" | sed -E 's/^[[:space:]*-]+//; s/[[:space:]]+$//')
          [ -n "$item" ] || continue
          key=$(svc_lookup "$item")
          if [ -n "$key" ]; then
            in_list "$key" "${services[@]}" || services+=("$key")
          else
            unresolved+=("critical service '$item' could not be mapped; replace this line with REQUIRED_SERVICE=<key> or REQUIRED_SERVICE=custom:<unit>[:port/proto]")
          fi
        done < <(printf '%s\n' "$line" | sed -E 's/,| and /\n/g')
        continue
      fi
    fi

    # free text: group tasks and other instructions
    [ "${#line}" -ge 12 ] || continue
    item=$(printf '%s' "$lower" | sed -nE 's/.*add (the )?(user )?"?([a-z_][a-z0-9_-]*)"? to (the )?(group )?"?([a-z_][a-z0-9_-]*)"?( group)?.*/\3:\6/p')
    if [ -n "$item" ]; then gadds+=("$item"); fi
    if printf '%s' "$lower" | grep -Eq "$kw_re"; then
      clean_field "$line" 400
      notes+=("$CF")
    fi
  done < <(readme_normalize "$src")

  [ "$seen_admins" = "1" ] || unresolved+=("no 'Authorized Administrators' section found in the README")
  [ "$seen_users" = "1" ] || unresolved+=("no 'Authorized Users' section found; if there are none, delete this line")
  [ "$seen_services" = "1" ] || unresolved+=("no 'Critical Services' section found; add REQUIRED_SERVICE lines (or confirm there are none) and delete this line")
  [ -n "$youname" ] || unresolved+=("no '(you)' account found; set YOU= to the account you log in as")

  {
    echo "# cpkit configuration DRAFT generated from: $src"
    echo "# Generated $(date '+%F %T'). Review every line against the README."
    echo "# Keys: YOU ADMIN USER GROUP_ADD(user:group) REQUIRED_SERVICE ALLOWED_PACKAGE"
    echo "#       SSH_PORT SSH_PASSWORD_AUTH(keep|yes|no) NOTE UNRESOLVED"
    echo "# Delete each UNRESOLVED line once you have dealt with it."
    echo "# Service keys: $(svc_keys | tr '\n' ' ')"
    echo
    echo "YOU=$youname"
    for name in "${admins[@]}"; do echo "ADMIN=$name"; done
    for name in "${users[@]}"; do echo "USER=$name"; done
    for name in "${gadds[@]}"; do echo "GROUP_ADD=$name"; done
    for name in "${services[@]}"; do echo "REQUIRED_SERVICE=$name"; done
    echo "SSH_PASSWORD_AUTH=keep"
    echo "USERS_REVIEWED=0"
    echo "SERVICES_REVIEWED=0"
    for name in "${notes[@]}"; do echo "NOTE=$name"; done
    for name in "${unresolved[@]}"; do echo "UNRESOLVED=$name"; done
  } > "$out"
}

mode_readme() {
  local src=${1:-} draft
  guard_linux
  if [ -z "$src" ] || [ ! -r "$src" ]; then
    echo "usage: cpkit readme <path-to-README (text or html)>" >&2
    return 1
  fi
  state_init || return 1
  draft=$(mk_tmp) || return 1
  readme_parse "$src" "$draft"
  if [ -e "$CFG_FILE" ]; then
    ui_warn "a configuration already exists: $CFG_FILE"
    ask_yn "Replace it with a new draft from this README? (the old one is kept as a .bak file)" n || return 0
    cp -a -- "$CFG_FILE" "$CFG_FILE.bak.$(date +%s)"
  fi
  cat -- "$draft" > "$CFG_FILE"
  chmod 600 "$CFG_FILE"
  rm -f -- "$CFG_SHA_FILE"
  ui_ok "draft written to $CFG_FILE (not confirmed)"
  config_show
  echo
  ui_info "Next: 'cpkit config edit' to correct it, then 'cpkit config confirm'."
}

config_show() {
  local u k uid_min
  if ! cfg_load; then ui_warn "no configuration yet: run 'cpkit readme <file>'"; return 1; fi
  uid_min=$(awk '$1 == "UID_MIN" { print $2 }' /etc/login.defs 2>/dev/null); uid_min=${uid_min:-1000}
  ui_title "Configuration ($CFG_FILE)"
  ui_kv "You" "${CFG_YOU:-<not set>}"
  ui_h2 "Authorized administrators"
  for u in "${CFG_ADMINS[@]}"; do
    if id "$u" >/dev/null 2>&1; then printf '  %s\n' "$u"; else printf '  %s   %s(not on this system: would be proposed for creation)%s\n' "$u" "$C_YEL" "$C_OFF"; fi
  done
  ui_h2 "Authorized users"
  for u in "${CFG_USERS[@]}"; do
    if id "$u" >/dev/null 2>&1; then printf '  %s\n' "$u"; else printf '  %s   %s(not on this system: would be proposed for creation)%s\n' "$u" "$C_YEL" "$C_OFF"; fi
  done
  ui_h2 "Accounts on this system that are NOT in either list (UID >= $uid_min)"
  awk -F: -v m="$uid_min" '$3 >= m && $3 < 60000 { print $1 }' /etc/passwd | while IFS= read -r u; do
    is_authorized "$u" || printf '  %s%s%s\n' "$C_MAG" "$u" "$C_OFF"
  done
  ui_h2 "Group tasks"
  for u in "${CFG_GROUP_ADDS[@]}"; do printf '  add %s to group %s\n' "${u%%:*}" "${u##*:}"; done
  ui_h2 "Required services"
  if [ "${#CFG_REQUIRED[@]}" -eq 0 ]; then echo "  (none listed)"; fi
  for k in "${CFG_REQUIRED[@]}"; do
    case "$k" in
      custom:*) printf '  %s\n' "$k" ;;
      *) printf '  %-12s units: %s   ports: %s\n' "$k" "$(svc_field "$k" 3)" "$(svc_field "$k" 5)" ;;
    esac
  done
  ui_h2 "Other settings"
  ui_kv "Allowed packages" "${CFG_ALLOWED_PKGS[*]:-none}"
  ui_kv "Extra SSH ports" "${CFG_SSH_PORTS[*]:-none}"
  ui_kv "SSH password auth" "$CFG_SSH_PASSWORD_AUTH"
  ui_kv "Users reviewed" "$CFG_USERS_REVIEWED"
  ui_kv "Services reviewed" "$CFG_SERVICES_REVIEWED"
  if [ "${#CFG_NOTES[@]}" -gt 0 ]; then
    ui_h2 "README instructions to read yourself (not acted on automatically)"
    for u in "${CFG_NOTES[@]}"; do printf '  - %s\n' "$u"; done
  fi
  if [ "${#CFG_PROBLEMS[@]}" -gt 0 ]; then
    ui_h2 "Problems that block confirmation"
    for u in "${CFG_PROBLEMS[@]}"; do printf '  %s- %s%s\n' "$C_RED" "$u" "$C_OFF"; done
  fi
  if cfg_confirmed; then ui_ok "configuration is CONFIRMED"; else ui_warn "configuration is NOT confirmed"; fi
}

_cfg_set_flag() {
  local tmp
  tmp=$(mk_tmp) || return 1
  kv_edit "$CFG_FILE" "$tmp" eq "$1" "$2" && cat -- "$tmp" > "$CFG_FILE"
  rm -f -- "$tmp"
}

mode_config() {
  local sub=${1:-show} before
  guard_linux
  state_init || return 1
  case "$sub" in
    show) config_show ;;
    edit)
      [ -e "$CFG_FILE" ] || { ui_err "no configuration yet: run 'cpkit readme <file>' or copy cpkit.conf.example to $CFG_FILE"; return 1; }
      before=$(sha_file "$CFG_FILE")
      "${EDITOR:-nano}" "$CFG_FILE" < /dev/tty
      if [ "$before" != "$(sha_file "$CFG_FILE")" ]; then
        rm -f -- "$CFG_SHA_FILE"
        ui_warn "configuration changed: confirmation cleared"
      fi
      config_show ;;
    confirm)
      config_show || return 1
      if [ "${#CFG_PROBLEMS[@]}" -gt 0 ]; then ui_err "resolve the problems above first ('cpkit config edit')"; return 1; fi
      echo
      if ask_yn "Do the administrator and user lists above match the README exactly and completely?" n; then
        _cfg_set_flag USERS_REVIEWED 1
      else
        _cfg_set_flag USERS_REVIEWED 0
        ui_warn "account fixes will stay blocked"
      fi
      if ask_yn "Is the required-services list above complete (including 'none')?" n; then
        _cfg_set_flag SERVICES_REVIEWED 1
      else
        _cfg_set_flag SERVICES_REVIEWED 0
        ui_warn "service, package and firewall fixes will stay blocked"
      fi
      if ask_typed "Type CONFIRM to record this configuration:" CONFIRM; then
        sha_file "$CFG_FILE" > "$CFG_SHA_FILE"
        ui_ok "configuration confirmed"
      else
        ui_warn "not confirmed"
        return 1
      fi ;;
    *) echo "usage: cpkit config [show|edit|confirm]" >&2; return 1 ;;
  esac
}
