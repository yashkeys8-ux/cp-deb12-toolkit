# shellcheck shell=bash
# apply.sh - apply individually approved fixes. This is the only mode (with
# 'users' and 'rollback') that changes the system, and it refuses to start
# unless every authorization condition holds.

# apply_authorize WHAT: platform + root + toolkit perms + confirmed config + typed phrase
apply_authorize() {
  local what=$1 phrase
  guard_linux
  require_root || return 1
  if [ "${BASH_VERSINFO[0]:-0}" -lt 5 ]; then ui_err "bash 5 or later is required"; return 1; fi
  guard_toolkit_perms "$CPKIT_ROOT" || return 1
  if ! guard_is_debian12; then
    if [ "${CPKIT_FLAG_DERIVATIVE:-0}" = "1" ] && guard_is_derivative; then
      ui_warn "This system is $(os_field PRETTY_NAME), not Debian 12. The toolkit is not designed or tested for it."
      ask_typed "Type exactly: THIS IS NOT DEBIAN 12" "THIS IS NOT DEBIAN 12" || { ui_err "refused"; return 1; }
      CPKIT_DERIVATIVE_OK=1
    else
      ui_err "System-changing modes run only on Debian 12 (found: $(os_field PRETTY_NAME))."
      ui_err "For a Debian derivative you may add --allow-derivative, at your own risk."
      return 1
    fi
  fi
  if ! cfg_load || ! cfg_confirmed; then
    ui_err "No confirmed configuration. Run 'cpkit readme <file>', then 'cpkit config confirm'."
    return 1
  fi
  if [ -e "$CPKIT_STATE/pam/IN_PROGRESS" ]; then
    ui_err "An interrupted PAM change is pending. Resolve it first: sh $(cat "$CPKIT_STATE/pam/IN_PROGRESS")/restore.sh"
    return 1
  fi
  phrase="$what ON $(hostname)"
  ui_warn "You are about to change this system: $(hostname) ($(os_field PRETTY_NAME))."
  echo "  - Take a VM snapshot first if you have not."
  echo "  - Keep a second root shell open (sudo -i in another terminal) until you have verified logins."
  ask_typed "Type exactly: $phrase" "$phrase" || { ui_err "authorization phrase did not match; nothing changed"; return 1; }
  CPKIT_APPLY_AUTHORIZED=1
  logf AUTH "$phrase"
  return 0
}

_fix_summary() {
  clean_field "$F_FIXER ${F_ARGV[*]:-}" 200
  printf '%s' "$CF"
}

mode_apply() {
  local measured=0 r dir appr hdr hmid haud hcfg pre ids=() id key i m n=0 ok=0 failed=0 gone=0 rc moved=0 res=""
  for i in "$@"; do
    case "$i" in
      --measured) measured=1 ;;
      --allow-derivative) CPKIT_FLAG_DERIVATIVE=1 ;;
      *) echo "usage: cpkit apply [--measured] [--allow-derivative]" >&2; return 1 ;;
    esac
  done
  guard_linux
  state_init || return 1
  r=$(latest_run)
  dir="$CPKIT_STATE/runs/$r"
  appr="$dir/approvals.tsv"
  if [ -z "$r" ] || [ ! -s "$appr" ]; then ui_err "nothing approved: run 'cpkit audit' then 'cpkit review'"; return 1; fi

  apply_authorize APPLY || return 1

  hdr=$(head -n 1 "$appr")
  hmid=$(printf '%s\n' "$hdr" | cut -f1); hmid=${hmid#\#machine=}
  haud=$(printf '%s\n' "$hdr" | cut -f2); haud=${haud#audit=}
  hcfg=$(printf '%s\n' "$hdr" | cut -f3); hcfg=${hcfg#cfgsha=}
  if [ "$hmid" != "$(machine_id)" ] || [ "$haud" != "$r" ]; then
    ui_err "the approvals file was made on another machine or for another audit; run 'cpkit review' again"; return 1
  fi
  if [ "$hcfg" != "$(sha_file "$CFG_FILE")" ]; then
    ui_err "the configuration changed after the review; run 'cpkit audit' and 'cpkit review' again"; return 1
  fi

  modules_load || return 1
  bk_init || { ui_err "cannot create the backup directory; nothing changed"; return 1; }

  # order: module order, with PAM profile changes before PAM line edits
  mapfile -t ids < <(
    grep -v '^#' "$appr" | while IFS= read -r id; do
      finding_get "$dir/findings.tsv" "$id" || continue
      key=99; i=0
      for m in "${MODULES[@]}"; do
        if [ "$m" = "$F_MOD" ]; then key=$((i * 10)); fi
        i=$((i + 1))
      done
      if [[ $F_FIXER != fxm_pam_enable_* ]]; then key=$((key + 5)); fi
      printf '%s\t%s\n' "$key" "$id"
    done | sort -n -s -k1,1 | cut -f2)
  if [ "${#ids[@]}" -eq 0 ]; then ui_info "no approved findings"; return 0; fi

  for id in "${ids[@]}"; do
    finding_get "$dir/findings.tsv" "$id" || continue
    case "$F_FIXER" in fx_quarantine|fxm_quarantine_post|fxm_user_delete|fxm_unit_neutralize|fxm_history_clear|fxm_conffile_restore) moved=1 ;; esac
  done
  if [ "$moved" = "1" ]; then
    ui_warn "Some approved fixes move files or delete accounts, which can remove forensic evidence."
    ask_yn "Have you already answered (or copied the evidence for) every Forensics Question?" n || { ui_err "stopped: do the forensics first"; return 1; }
  fi

  ui_info "re-checking that approved findings are still present"
  pre="$TMPD/pre"
  CPKIT_QUIET=1 run_detect "$pre"

  : > "$dir/applied.tsv"
  if [ "$measured" = "1" ]; then score_snapshot "baseline before apply"; fi

  ui_title "Applying ${#ids[@]} approved fix(es)"
  for id in "${ids[@]}"; do
    n=$((n + 1))
    finding_get "$dir/findings.tsv" "$id" || continue
    ui_hr
    printf '%s[%s/%s]%s %s\n' "$C_DIM" "$n" "${#ids[@]}" "$C_OFF" "$F_TITLE"
    ui_kv "fix" "${T_DESC[$F_TYPE]:-$F_FIXER}"
    if ! gate_ok "$F_GATE"; then
      ui_warn "skipped: needs confirmed README data ($F_GATE)"; continue
    fi
    if ! grep -q "^$id$TAB" "$pre/findings.tsv"; then
      ui_info "skipped: no longer detected (already fixed or changed)"; gone=$((gone + 1)); continue
    fi
    if [[ ! $F_FIXER =~ ^fxm?_[a-z0-9_]+$ ]] || ! declare -F "$F_FIXER" >/dev/null; then
      ui_err "skipped: fixer '$F_FIXER' is not available"; failed=$((failed + 1)); continue
    fi
    if [ "$F_RISK" = "high" ]; then
      ask_yn "  High-risk fix. Apply it now?" n || { ui_info "skipped by operator"; continue; }
    fi
    CUR_FINDING=$id
    "$F_FIXER" "${F_ARGV[@]}"
    rc=$?
    CUR_FINDING=manual
    case "$rc" in
      0) ui_ok "applied"; ok=$((ok + 1)); res=applied ;;
      3) ui_info "nothing to do (already absent)"; gone=$((gone + 1)); res=absent ;;
      *) ui_err "fix failed (code $rc); see $LOGFILE"; failed=$((failed + 1)); res=failed ;;
    esac
    printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$F_TYPE" "$res" "$F_TITLE" "$(_fix_summary)" >> "$dir/applied.tsv"
    score_event "$id" "$F_TYPE" "$(_fix_summary)" "$res"
    if [ "$measured" = "1" ] && [ "$res" = "applied" ]; then
      echo "  Wait for the scoring report to refresh, then record the score."
      score_snapshot "after $id"
    fi
  done

  ui_title "Apply finished"
  ui_kv "applied" "$ok"
  ui_kv "already fixed" "$gone"
  ui_kv "failed" "$failed"
  ui_kv "backups" "$BK_DIR"
  ui_kv "journal" "$JOURNAL"
  ui_info "Running verification"
  verify_run
  ui_info "Record the score with 'cpkit score add'. Undo with 'cpkit rollback'."
}
