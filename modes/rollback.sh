# shellcheck shell=bash
# rollback.sh - replay the journal in reverse. Each journal entry stores the
# inverse operation; operations are dispatched by name (never eval'd).
# Anything that cannot be reversed automatically is listed at the end.

RB_MANUAL=()

# rb_op OP ARGS...: perform one inverse operation. 0 ok, 1 failed, 2 manual
rb_op() {
  local op=$1 cur f hash line u
  shift
  case "$op" in
    restore_file)   # path backup post_sha
      if [ -e "$1" ] && [ -n "${3:-}" ] && [ "$(sha_file "$1")" != "$3" ]; then
        ui_warn "$1 has changed since the toolkit edited it."
        ask_yn "  Overwrite it with the backup anyway?" n || return 2
      fi
      bk_file "$1" || ui_warn "could not back up the current $1 before restoring"
      bk_restore "$2" "$1" ;;
    unquarantine)   # quarantined original
      if [ -e "$2" ] || [ -L "$2" ]; then ui_warn "$2 exists again; leaving the quarantined copy at $1"; return 2; fi
      if [ ! -e "$1" ] && [ ! -L "$1" ]; then ui_warn "quarantined copy missing: $1"; return 1; fi
      mkdir -p -- "$(dirname -- "$2")" && mv -- "$1" "$2" ;;
    unit_state)     # unit was_enabled was_active
      unit_name_ok "$1" || return 1
      case "$2" in
        enabled|enabled-runtime) systemctl unmask "$1" >/dev/null 2>&1; systemctl enable "$1" >/dev/null 2>&1 ;;
        disabled) systemctl unmask "$1" >/dev/null 2>&1; systemctl disable "$1" >/dev/null 2>&1 ;;
        masked) systemctl mask "$1" >/dev/null 2>&1 ;;
        *) systemctl unmask "$1" >/dev/null 2>&1 ;;
      esac
      case "$3" in
        active) systemctl start "$1" >/dev/null 2>&1 ;;
        inactive|failed|unknown) systemctl stop "$1" >/dev/null 2>&1 ;;
      esac
      return 0 ;;
    group_add) gpasswd -a "$1" "$2" >/dev/null ;;
    group_del) gpasswd -d "$1" "$2" >/dev/null ;;
    chmod)          # path mode uid gid
      [ -e "$1" ] || return 1
      chmod -- "$2" "$1" && chown -- "$3:$4" "$1" ;;
    setcap) setcap "$2" "$1" ;;
    ufw)            # original rule words
      case "$1" in allow|deny|reject|limit|route|default|logging) ufw "$@" >/dev/null ;; *) return 1 ;; esac ;;
    ufw_delete) ufw --force delete "$@" >/dev/null ;;
    ufw_disable) ufw disable >/dev/null ;;
    sysctl_w) sysctl -w "$1=$2" >/dev/null ;;
    user_unlock) usermod -U "$1" ;;
    user_lock) usermod -L "$1" ;;
    user_shell) usermod -s "$2" "$1" ;;
    user_gid) usermod -g "$2" "$1" ;;
    user_chage) chage -M "$2" -m "$3" -W "$4" "$1" ;;
    user_hash)      # name saved-shadow-line-file
      [ -r "$2" ] || return 1
      hash=$(cut -d: -f2 "$2")
      printf '%s:%s\n' "$1" "$hash" | chpasswd -e ;;
    user_recreate) rb_user_recreate "$1" ;;
    apt_hold) apt-mark hold "$1" >/dev/null ;;
    post) run_post "$1" ;;
    reload) validate_kind "$1" && reload_kind "$1" ;;
    pam_restore)
      [ -r "$1/restore.sh" ] || return 1
      sh "$1/restore.sh" rollback ;;
    manual) RB_MANUAL+=("$*"); return 2 ;;
    *) ui_err "unknown journal operation '$op'"; return 1 ;;
  esac
}

# rb_user_recreate DIR: best-effort recreation of a deleted account from saved lines
rb_user_recreate() {
  local d=$1 name uid gid gecos home shell hash g pw _x
  [ -r "$d/passwd.line" ] || return 1
  IFS=: read -r name pw uid gid gecos home shell < "$d/passwd.line"
  if id "$name" >/dev/null 2>&1; then ui_warn "$name already exists"; return 2; fi
  if ! getent group "$gid" >/dev/null; then groupadd -g "$gid" "$name" || return 1; fi
  useradd -u "$uid" -g "$gid" -d "$home" -s "${shell:-/bin/bash}" -c "$gecos" -M "$name" || return 1
  if [ -r "$d/shadow.line" ]; then
    hash=$(cut -d: -f2 "$d/shadow.line")
    printf '%s:%s\n' "$name" "$hash" | chpasswd -e
  fi
  if [ -r "$d/groups.txt" ]; then
    for g in $(cat "$d/groups.txt"); do
      getent group "$g" >/dev/null && gpasswd -a "$name" "$g" >/dev/null 2>&1
    done
  fi
  if [ -r "$d/home.tgz" ] && [ ! -e "$home" ]; then
    tar -C "$(dirname -- "$home")" -xzf "$d/home.tgz" || ui_warn "could not unpack the saved home directory"
  fi
  if [ -r "$d/crontab.txt" ] && [ -s "$d/crontab.txt" ]; then crontab -u "$name" "$d/crontab.txt"; fi
  RB_MANUAL+=("account $name was recreated from saved data; files it owned outside $home were not restored")
  return 0
}

mode_rollback() {
  local sel=${1:-} val=${2:-} ts run jid fid spec desc n=0 ok=0 bad=0 man=0 rc
  local -a argv
  guard_linux
  state_init || return 1
  if [ ! -s "$JOURNAL" ]; then ui_info "journal is empty: nothing to roll back"; return 0; fi
  modules_load || return 1

  if [ -z "$sel" ]; then
    ui_title "Rollback"
    echo "  Runs with changes not yet rolled back:"
    while IFS=$'\t' read -r ts run jid fid spec desc; do
      jr_is_rolled "$jid" || printf '%s\n' "$run"
    done < "$JOURNAL" | sort | uniq -c | sed 's/^/   /'
    echo
    echo "  1) roll back the most recent run        2) roll back a specific run"
    echo "  3) roll back one finding                4) roll back EVERYTHING        q) cancel"
    ask_key "  choice:" "1234q" || return 0
    case "$REPLY_KEY" in
      1) sel=--run; val=$(tail -n 1 "$JOURNAL" | cut -f2) ;;
      2) ask_line "  run id:" || return 0; sel=--run; val=$REPLY_LINE ;;
      3) ask_line "  finding id:" || return 0; sel=--finding; val=$REPLY_LINE ;;
      4) sel=--all ;;
      *) return 0 ;;
    esac
  fi
  case "$sel" in
    --run|--finding) [ -n "$val" ] || { ui_err "missing value for $sel"; return 1; } ;;
    --all) ;;
    *) echo "usage: cpkit rollback [--run RUNID | --finding ID | --all]" >&2; return 1 ;;
  esac

  guard_toolkit_perms "$CPKIT_ROOT" || return 1
  if ! guard_is_debian12 && ! guard_is_derivative; then ui_err "rollback runs only on Debian-family Linux"; return 1; fi
  ui_warn "Rollback will change this system: $(hostname). Selection: $sel ${val:-}"
  ask_typed "Type exactly: ROLLBACK" ROLLBACK || { ui_err "cancelled"; return 1; }
  guard_is_debian12 || CPKIT_DERIVATIVE_OK=1
  CPKIT_APPLY_AUTHORIZED=1
  bk_init || return 1
  RB_MANUAL=()

  while IFS=$'\t' read -r ts run jid fid spec desc; do
    [ -n "$jid" ] || continue
    case "$sel" in
      --run) [ "$run" = "$val" ] || continue ;;
      --finding) [ "$fid" = "$val" ] || continue ;;
    esac
    if jr_is_rolled "$jid"; then continue; fi
    n=$((n + 1))
    argv=()
    IFS=$US read -r -a argv <<< "$spec"
    printf '  %s  ' "$desc"
    rb_op "${argv[@]}"
    rc=$?
    case "$rc" in
      0) printf '%sundone%s\n' "$C_GRN" "$C_OFF"; jr_mark_rolled "$jid"; ok=$((ok + 1)) ;;
      2) printf '%smanual%s\n' "$C_YEL" "$C_OFF"; jr_mark_rolled "$jid"; man=$((man + 1)) ;;
      *) printf '%sFAILED%s\n' "$C_RED" "$C_OFF"; bad=$((bad + 1)); logf ERR "rollback failed: $jid $desc" ;;
    esac
    score_event "$fid" "rollback.undo" "$desc" "rolledback"
  done < <(tac "$JOURNAL")

  ui_title "Rollback finished"
  ui_kv "entries" "$n"
  ui_kv "undone" "$ok"
  ui_kv "manual" "$man"
  ui_kv "failed" "$bad"
  if [ "${#RB_MANUAL[@]}" -gt 0 ]; then
    ui_h2 "Needs manual recovery"
    printf '  - %s\n' "${RB_MANUAL[@]}"
  fi
  echo "  Not reversible by rollback: package upgrades, data inside purged packages, processes"
  echo "  that were killed, passwords changed outside the toolkit. See docs/RECOVERY.md."
  if [ "$bad" -gt 0 ]; then ui_err "some entries failed; they remain in the journal. Backups: $CPKIT_STATE/backups and $CPKIT_STATE/pristine"; fi
}
