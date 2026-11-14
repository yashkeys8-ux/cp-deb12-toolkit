# shellcheck shell=bash
# fixers.sh - the shared fix primitives. Every primitive:
#   1. re-checks the apply guard (cannot run on macOS, as non-root, or unauthorized),
#   2. takes a verified backup before changing anything (or refuses),
#   3. journals the inverse operation,
#   4. returns 0 changed/ok, 3 already absent, anything else failure.
# Nothing here is executed during development; see docs/STATIC_VALIDATION.md.

FX_LAST_BACKUP=""
FX_LAST_PATH=""
FX_CHANGED=0
FX_NEW_MODE=644
APT_UPDATED=0
APT_OPTS=(-y -q -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef)

fx_begin() {
  if guard_apply; then return 0; fi
  ui_err "fix refused: $(guard_explain)"
  return 97
}

# _fx_commit_file TMP PATH DESC: install TMP over PATH (backup + journal). No-op if identical.
_fx_commit_file() {
  local tmp=$1 path=$2 desc=$3 inst post
  FX_CHANGED=0
  if [ -f "$path" ] && cmp -s -- "$tmp" "$path"; then rm -f -- "$tmp"; return 0; fi
  if ! bk_file "$path"; then
    rm -f -- "$tmp"
    ui_err "backup of $path failed or could not be verified; nothing changed"
    return 1
  fi
  FX_LAST_BACKUP=$BK_LAST
  FX_LAST_PATH=$path
  # mktemp creates the file exclusively (O_EXCL), so a planted symlink with a
  # guessable name cannot redirect this root write
  inst=$(mktemp "$path.cpkit-new.XXXXXX") || { rm -f -- "$tmp"; ui_err "cannot create a temporary file next to $path"; return 1; }
  if ! cat -- "$tmp" > "$inst"; then rm -f -- "$tmp" "$inst"; ui_err "cannot write next to $path"; return 1; fi
  if [ -e "$path" ]; then
    chmod --reference="$path" -- "$inst" && chown --reference="$path" -- "$inst"
  else
    chmod "$FX_NEW_MODE" -- "$inst"
  fi
  if ! mv -f -- "$inst" "$path"; then rm -f -- "$tmp" "$inst"; return 1; fi
  rm -f -- "$tmp"
  post=$(sha_file "$path")
  jr_add "$desc" restore_file "$path" "$FX_LAST_BACKUP" "$post"
  FX_CHANGED=1
  return 0
}

# _dir_trusted DIR: owned by root and not writable by group/other (sticky dirs are not trusted)
_dir_trusted() {
  local m
  m=$(stat -c '%u %a' -- "$1" 2>/dev/null) || return 1
  [ "${m%% *}" = "0" ] || return 1
  [ $(( 0${m##* } & 022 )) -eq 0 ]
}

_fx_resolve() {
  FXP=$1
  if [ -L "$FXP" ]; then
    # a symlink placed by a non-root user (e.g. ~/.ssh/authorized_keys -> /etc/shadow)
    # must not steer a root edit to another file
    if ! _dir_trusted "$(dirname -- "$FXP")"; then
      ui_err "refusing: $1 is a symlink in a directory that a non-root user controls; inspect it by hand"
      return 1
    fi
    FXP=$(readlink -f -- "$FXP")
  fi
  case "$FXP" in /*) ;; *) ui_err "not an absolute path: $1"; return 1 ;; esac
  if is_scoring_path "$FXP"; then ui_err "refusing to touch scoring-engine path $FXP"; return 1; fi
  return 0
}

# fx_kv FILE STYLE KEY VALUE [SCOPE] [COMMENTCHAR]
fx_kv() {
  local file=$1 style=$2 key=$3 val=$4 scope=${5:-} cc=${6:-#} tmp src
  fx_begin || return $?
  _fx_resolve "$file" || return 1
  tmp=$(mk_tmp) || return 1
  src=$FXP
  [ -e "$src" ] || src=/dev/null
  kv_edit "$src" "$tmp" "$style" "$key" "$val" "$scope" "$cc" || { rm -f -- "$tmp"; return 1; }
  _fx_commit_file "$tmp" "$FXP" "set '$key' to '$val' in $FXP"
}

# _fx_line FILE LINENO SHA MODE [NEW] [CC]
_fx_line() {
  local file=$1 n=$2 sha=$3 mode=$4 new=${5:-} cc=${6:-#} tmp
  fx_begin || return $?
  _fx_resolve "$file" || return 1
  [ -f "$FXP" ] || return 3
  line_locate "$FXP" "$n" "$sha" || return 3
  tmp=$(mk_tmp) || return 1
  line_edit "$FXP" "$tmp" "$LL_N" "$mode" "$new" "$cc" || { rm -f -- "$tmp"; return 1; }
  _fx_commit_file "$tmp" "$FXP" "$mode line $LL_N of $FXP"
}
fx_remove_line()  { _fx_line "$1" "$2" "$3" remove; }
fx_replace_line() { _fx_line "$1" "$2" "$3" replace "${4:-}"; }
fx_comment_line() { _fx_line "$1" "$2" "$3" comment "" "${4:-#}"; }

# fx_yaml_item_remove FILE LINENO SHA
fx_yaml_item_remove() {
  local tmp
  fx_begin || return $?
  _fx_resolve "$1" || return 1
  [ -f "$FXP" ] || return 3
  line_locate "$FXP" "$2" "$3" || return 3
  tmp=$(mk_tmp) || return 1
  yaml_item_remove "$FXP" "$tmp" "$LL_N" || { rm -f -- "$tmp"; return 1; }
  _fx_commit_file "$tmp" "$FXP" "remove list item at line $LL_N of $FXP"
}

# fx_write_file PATH MODE  (content on stdin)
fx_write_file() {
  local tmp
  fx_begin || return $?
  _fx_resolve "$1" || return 1
  tmp=$(mk_tmp) || return 1
  cat > "$tmp"
  FX_NEW_MODE=${2:-644}
  _fx_commit_file "$tmp" "$FXP" "write $FXP"
  local rc=$?
  FX_NEW_MODE=644
  return "$rc"
}

# fx_truncate FILE
fx_truncate() {
  fx_begin || return $?
  _fx_resolve "$1" || return 1
  [ -f "$FXP" ] || return 3
  [ -s "$FXP" ] || return 0
  fx_write_file "$FXP" < /dev/null
}

# fx_json_del_key FILE KEY: remove a top-level key from a JSON file (needs python3)
fx_json_del_key() {
  local tmp
  fx_begin || return $?
  _fx_resolve "$1" || return 1
  [ -f "$FXP" ] || return 3
  have python3 || { ui_err "python3 not available; edit $FXP by hand"; return 1; }
  tmp=$(mk_tmp) || return 1
  if ! python3 -I - "$FXP" "$2" "$tmp" <<'PY'
import json, sys
src, key, out = sys.argv[1:4]
with open(src) as f:
    data = json.load(f)
if not isinstance(data, dict):
    sys.exit(2)
data.pop(key, None)
with open(out, "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PY
  then rm -f -- "$tmp"; ui_err "could not parse $FXP as JSON; nothing changed"; return 1; fi
  _fx_commit_file "$tmp" "$FXP" "remove key '$2' from $FXP"
}

QUARANTINE_DENY=" / /etc /usr /bin /sbin /lib /lib64 /boot /home /root /var /opt /srv /tmp /dev /proc /sys /run /usr/bin /usr/sbin /usr/lib /usr/local /usr/local/bin /usr/local/sbin /usr/share /var/lib /var/www /var/log /var/spool /etc/ssh /etc/pam.d /etc/security /etc/sudoers /etc/sudoers.d /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/fstab /etc/systemd /etc/systemd/system /etc/cron.d /etc/apt /etc/default /etc/grub.d "

quarantine_allowed() {
  local p=$1
  case "$p" in /*) ;; *) return 1 ;; esac
  case "$p" in */../*|*/..|*/./*) return 1 ;; esac
  case "$QUARANTINE_DENY" in *" $p "*) return 1 ;; esac
  case "$p" in "$CPKIT_STATE"|"$CPKIT_STATE"/*) return 1 ;; esac
  if is_scoring_path "$p"; then return 1; fi
  return 0
}

# fx_quarantine PATH: move a file or directory into the quarantine area (never deletes)
fx_quarantine() {
  local p=$1 dest qd
  fx_begin || return $?
  if [ ! -e "$p" ] && [ ! -L "$p" ]; then return 3; fi
  if ! quarantine_allowed "$p"; then ui_err "refusing to quarantine protected path: $p"; return 1; fi
  qd="$CPKIT_STATE/quarantine/$RUNID"
  dest="$qd$p"
  if [ -e "$dest" ] || [ -L "$dest" ]; then dest="$dest.$(date +%s)"; fi
  mkdir -p -- "$(dirname -- "$dest")" || return 1
  stat -c '%n|%F|%a|%U|%G|%s|%y' -- "$p" >> "$qd/META.txt" 2>/dev/null
  if ! mv -- "$p" "$dest"; then ui_err "could not move $p"; return 1; fi
  jr_add "quarantined $p -> $dest" unquarantine "$dest" "$p"
  return 0
}

# fx_chmod PATH MODE [OWNER] [GROUP]   MODE may be octal or symbolic
fx_chmod() {
  local p=$1 mode=$2 owner=${3:-} group=${4:-} old new
  fx_begin || return $?
  _fx_resolve "$p" || return 1
  [ -e "$FXP" ] || return 3
  old=$(stat -c '%a %u %g' -- "$FXP") || return 1
  chmod -- "$mode" "$FXP" || return 1
  if [ -n "$owner" ] && [ "$owner" != "-" ]; then
    chown -- "$owner${group:+:$group}" "$FXP" || return 1
  fi
  new=$(stat -c '%a %u %g' -- "$FXP")
  if [ "$old" = "$new" ]; then return 0; fi
  # shellcheck disable=SC2086
  jr_add "chmod/chown $FXP ($old -> $new)" chmod "$FXP" $old
  return 0
}

unit_name_ok() { [[ $1 =~ ^[A-Za-z0-9@:._-]+$ ]]; }

# _unit_state UNIT -> UST_EN, UST_AC
_unit_state() {
  UST_EN=$(systemctl is-enabled "$1" 2>/dev/null); UST_EN=${UST_EN:-unknown}
  UST_AC=$(systemctl is-active "$1" 2>/dev/null); UST_AC=${UST_AC:-unknown}
}

# fx_unit_disable UNIT [mask]
fx_unit_disable() {
  local u=$1 mask=${2:-}
  fx_begin || return $?
  unit_name_ok "$u" || return 1
  if [[ $u =~ $SCORING_NAME_RE ]]; then ui_err "refusing to touch scoring unit $u"; return 1; fi
  if unit_required "$u"; then ui_err "$u belongs to a README-required service; not disabling"; return 1; fi
  _unit_state "$u"
  jr_add "disable $u (was $UST_EN/$UST_AC)" unit_state "$u" "$UST_EN" "$UST_AC"
  run systemctl disable --now "$u" >/dev/null 2>&1 || run systemctl stop "$u" >/dev/null 2>&1
  if [ "$mask" = "mask" ]; then run systemctl mask "$u" >/dev/null 2>&1; fi
  _unit_state "$u"
  if [ "$UST_AC" = "active" ]; then ui_err "$u is still active"; return 1; fi
  return 0
}

# fx_unit_enable UNIT
fx_unit_enable() {
  local u=$1
  fx_begin || return $?
  unit_name_ok "$u" || return 1
  _unit_state "$u"
  jr_add "enable $u (was $UST_EN/$UST_AC)" unit_state "$u" "$UST_EN" "$UST_AC"
  if [ "$UST_EN" = "masked" ]; then run systemctl unmask "$u" >/dev/null 2>&1; fi
  run systemctl enable --now "$u" >/dev/null 2>&1
  _unit_state "$u"
  case "$UST_AC" in
    active) return 0 ;;
  esac
  # timers/sockets and oneshots may legitimately report other states
  case "$UST_EN" in enabled|static|alias|indirect) return 0 ;; esac
  ui_err "$u did not come up (enabled=$UST_EN active=$UST_AC); see: systemctl status $u"
  return 1
}

# fx_group_del USER GROUP / fx_group_add USER GROUP
fx_group_del() {
  local u=$1 g=$2
  fx_begin || return $?
  getent group "$g" >/dev/null || return 3
  if ! id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -Fxq -- "$g"; then return 3; fi
  if [ "$g" = "sudo" ] && { [ "$u" = "$CFG_YOU" ] || [ "$u" = "${SUDO_USER:-}" ]; }; then
    ui_err "refusing to remove $u (you) from sudo"; return 1
  fi
  run gpasswd -d "$u" "$g" >/dev/null || return 1
  jr_add "removed $u from group $g" group_add "$u" "$g"
}
fx_group_add() {
  local u=$1 g=$2
  fx_begin || return $?
  id "$u" >/dev/null 2>&1 || { ui_err "no such user: $u"; return 1; }
  getent group "$g" >/dev/null || { ui_err "no such group: $g"; return 1; }
  if id -nG "$u" | tr ' ' '\n' | grep -Fxq -- "$g"; then return 0; fi
  run gpasswd -a "$u" "$g" >/dev/null || return 1
  jr_add "added $u to group $g" group_del "$u" "$g"
}

apt_update_once() {
  if [ "$APT_UPDATED" = "1" ]; then return 0; fi
  ui_info "refreshing package lists (apt-get update)"
  if DEBIAN_FRONTEND=noninteractive run apt-get update -q; then APT_UPDATED=1; return 0; fi
  ui_warn "apt-get update failed (network, or a broken source). Package fixes may fail."
  return 1
}

# fx_pkg_install PKG...
fx_pkg_install() {
  local p todo=()
  fx_begin || return $?
  for p in "$@"; do
    [[ $p =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || { ui_err "bad package name: $p"; return 1; }
    pkg_installed "$p" || todo+=("$p")
  done
  if [ "${#todo[@]}" -eq 0 ]; then return 0; fi
  apt_update_once
  if ! DEBIAN_FRONTEND=noninteractive run apt-get install "${APT_OPTS[@]}" "${todo[@]}"; then
    ui_err "install failed: ${todo[*]}"; return 1
  fi
  jr_add "installed ${todo[*]}" manual "to undo: apt-get purge ${todo[*]}"
}

# fx_pkg_purge PKG: simulate first; refuse if anything protected would go
fx_pkg_purge() {
  local p=$1 sim s bad="" n cf
  fx_begin || return $?
  [[ $p =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || { ui_err "bad package name: $p"; return 1; }
  pkg_installed "$p" || return 3
  if pkg_protected "$p"; then ui_err "$p is protected (required service, core system, or ALLOWED_PACKAGE)"; return 1; fi
  sim=$(apt-get -s purge "$p" 2>/dev/null | awk '/^(Purg|Remv) /{print $2}')
  if [ -z "$sim" ]; then ui_err "could not simulate removal of $p"; return 1; fi
  for s in $sim; do
    if [ "$s" != "$p" ] && pkg_protected "$s"; then bad+=" $s"; fi
  done
  if [ -n "$bad" ]; then ui_err "purging $p would also remove protected package(s):$bad; skipped"; return 1; fi
  n=$(printf '%s\n' "$sim" | grep -c .)
  if [ "$n" -gt 15 ]; then ui_err "purging $p would remove $n packages; do this one by hand"; return 1; fi
  if [ "$n" -gt 1 ]; then
    ui_warn "purging $p also removes: $(printf '%s ' $sim)"
    ask_yn "Continue?" n || return 1
  fi
  while IFS= read -r cf; do
    cf=${cf# }; cf=${cf%% *}
    [ -n "$cf" ] && [ -e "$cf" ] && bk_file "$cf"
  done < <(dpkg-query -W -f='${Conffiles}\n' "$p" 2>/dev/null)
  if ! DEBIAN_FRONTEND=noninteractive run apt-get purge "${APT_OPTS[@]}" "$p"; then
    ui_err "purge of $p failed"; return 1
  fi
  jr_add "purged $p ($n package(s))" manual "to undo: apt-get install $p; its config files were saved under $BK_DIR"
}

# fxm_conffile_restore PKG PATH: put back the package's pristine copy of a
# modified conffile (used for /etc/init.d scripts). The modified file is backed
# up and journaled first, so rollback restores it.
fxm_conffile_restore() {
  local p=$1 f=$2 aside
  fx_begin || return $?
  [[ $p =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || { ui_err "bad package name: $p"; return 1; }
  case "$f" in /etc/init.d/[A-Za-z0-9]*) ;; *) ui_err "not an init.d script: $f"; return 1 ;; esac
  case "$f" in */../*|*/..) return 1 ;; esac
  [ -f "$f" ] && [ ! -L "$f" ] || return 3
  pkg_installed "$p" || { ui_err "$p is not installed"; return 1; }
  dpkg-query -W -f='${Conffiles}\n' "$p" 2>/dev/null | awk '{ print $1 }' | grep -Fxq -- "$f" \
    || { ui_err "$f is not a conffile of $p; not touching it"; return 1; }
  bk_file "$f" || { ui_err "backup of $f failed; nothing changed"; return 1; }
  jr_add "restored the packaged copy of $f" restore_file "$f" "$BK_LAST" ""
  aside="$f.cpkit-modified.$$"
  mv -- "$f" "$aside" || return 1
  apt_update_once
  if ! DEBIAN_FRONTEND=noninteractive run apt-get install --reinstall "${APT_OPTS[@]}" -o Dpkg::Options::=--force-confmiss "$p" \
     || [ ! -f "$f" ]; then
    ui_err "reinstall of $p did not restore $f; putting the modified copy back"
    [ -e "$f" ] || mv -- "$aside" "$f"
    rm -f -- "$aside"
    return 1
  fi
  rm -f -- "$aside"
  run systemctl daemon-reload
  ui_info "restored $f from $p (the modified version is in $BK_DIR and in the journal)"
  return 0
}

# ------------------------- validated edits -----------------------------------
kind_unit() {
  case "$1" in
    sshd) echo ssh ;;
    apache) echo apache2 ;;
    nginx) echo nginx ;;
    vsftpd) echo vsftpd ;;
    redis) echo redis-server ;;
    mariadb) echo mariadb ;;
    samba) echo smbd ;;
    *) echo "" ;;
  esac
}

# validate_kind KIND: syntax-check the service configuration without restarting
validate_kind() {
  case "$1" in
    sshd) have sshd || return 0; mkdir -p /run/sshd 2>/dev/null; run sshd -t ;;
    apache) have apache2ctl || return 0; run apache2ctl configtest >/dev/null 2>&1 ;;
    nginx) have nginx || return 0; run nginx -t >/dev/null 2>&1 ;;
    sudoers) run visudo -c >/dev/null 2>&1 ;;
    samba) have testparm || return 0; run testparm -s >/dev/null 2>&1 ;;
    compose)
      if have docker && docker compose version >/dev/null 2>&1; then
        run docker compose -f "$FX_LAST_PATH" config -q >/dev/null 2>&1
      else
        ui_warn "docker compose not available; $FX_LAST_PATH was not syntax-checked"
        return 0
      fi ;;
    *) return 0 ;;
  esac
}

# reload_kind KIND: reload/restart the service if it is running; non-zero if it died
reload_kind() {
  local kind=$1 u was
  case "$kind" in
    php)
      for u in $(systemctl list-units --type=service --state=active --no-legend 'php*-fpm.service' 2>/dev/null | awk '{print $1}'); do
        run systemctl reload "$u" >/dev/null 2>&1
      done
      return 0 ;;
  esac
  u=$(kind_unit "$kind")
  [ -n "$u" ] || return 0
  was=$(systemctl is-active "$u" 2>/dev/null)
  [ "$was" = "active" ] || return 0
  case "$kind" in
    sshd|apache|nginx|samba) run systemctl reload "$u" >/dev/null 2>&1 || run systemctl restart "$u" >/dev/null 2>&1 ;;
    *) run systemctl restart "$u" >/dev/null 2>&1 ;;
  esac
  sleep 1
  [ "$(systemctl is-active "$u" 2>/dev/null)" = "active" ]
}

# fxm_validated KIND PRIMITIVE ARGS...: run a file primitive, then validate the
# service config and reload. On validation or reload failure the file is
# restored from its backup and the service reloaded again.
fxm_validated() {
  local kind=$1 prim=$2 rc jid rjid
  shift 2
  fx_begin || return $?
  [[ $prim =~ ^fx_[a-z_]+$ ]] && declare -F "$prim" >/dev/null || { ui_err "unknown primitive $prim"; return 1; }
  FX_CHANGED=0
  # journaled first so that rollback (reverse order) restores the file, then reloads the service
  jr_add "reload $kind after its config is rolled back" reload "$kind"
  rjid=$JR_LAST
  "$prim" "$@"
  rc=$?
  if [ "$rc" -ne 0 ] || [ "$FX_CHANGED" != "1" ]; then jr_mark_rolled "$rjid"; return "$rc"; fi
  jid=$JR_LAST
  if validate_kind "$kind" && reload_kind "$kind"; then return 0; fi
  ui_err "$kind validation/reload failed after the change; restoring $FX_LAST_PATH"
  if bk_restore "$FX_LAST_BACKUP" "$FX_LAST_PATH"; then
    jr_mark_rolled "$jid"
    jr_mark_rolled "$rjid"
    reload_kind "$kind" || ui_err "$kind did not come back after restore: check 'systemctl status $(kind_unit "$kind")' NOW"
  else
    ui_err "RESTORE FAILED for $FX_LAST_PATH. Backup is at: $FX_LAST_BACKUP"
  fi
  return 1
}

# fxm_quarantine_post POST PATH: quarantine, then run a follow-up
#   POST daemon-reload | update-grub | ldconfig | none
fxm_quarantine_post() {
  local post=$1 p=$2 rc
  fx_begin || return $?
  case "$post" in daemon-reload|update-grub|ldconfig|none) ;; *) return 1 ;; esac
  # journaled first so that rollback (reverse order) restores the file, then re-runs the follow-up
  [ "$post" = "none" ] || jr_add "follow-up after quarantine of $p" post "$post"
  fx_quarantine "$p"
  rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  run_post "$post"
}

run_post() {
  case "$1" in
    daemon-reload) run systemctl daemon-reload ;;
    update-grub) if have update-grub; then run update-grub >/dev/null 2>&1; else ui_warn "update-grub not found; regenerate grub.cfg by hand"; fi ;;
    ldconfig) run ldconfig ;;
    *) return 0 ;;
  esac
}

# fxm_unit_neutralize UNIT FILE: stop + disable a unit, then quarantine its unit file
fxm_unit_neutralize() {
  local u=$1 f=$2
  fx_begin || return $?
  fx_unit_disable "$u" || return 1
  fxm_quarantine_post daemon-reload "$f"
}

# fxm_unit_remove_line FILE LINENO SHA: remove one line from a unit file / drop-in
fxm_unit_remove_line() {
  fx_begin || return $?
  jr_add "daemon-reload after unit edit" post daemon-reload
  fx_remove_line "$1" "$2" "$3" || return $?
  run systemctl daemon-reload
}
