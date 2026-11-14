# shellcheck shell=bash
# review.sh - interactive review. Shows evidence, proposed fix, risk and
# reversibility for each finding and records approve/skip. Changes nothing on
# the system; it only writes the approvals file in the state directory.

review_show() {
  local dir=$1 n=$2 total=$3 col
  col=$(class_color "$F_CLASS")
  ui_hr
  printf '%s[%s/%s]%s %s%s%s\n' "$C_DIM" "$n" "$total" "$C_OFF" "$C_BLD" "$F_TITLE" "$C_OFF"
  ui_kv "class" "$col$F_CLASS$C_OFF"
  ui_kv "scoring basis" "T$F_TIER: $(tier_text "$F_TIER")"
  ui_kv "proposed fix" "${T_DESC[$F_TYPE]:-$F_FIXER}"
  if [ "$F_FIXER" != "none" ]; then
    ui_kv "command" "$F_FIXER ${F_ARGV[*]:-}"
  fi
  ui_kv "risk of the fix" "$F_RISK"
  ui_kv "reversibility" "$(undo_text "$F_UNDO")"
  if [ "$F_GATE" != "none" ] && ! gate_ok "$F_GATE"; then
    ui_kv "blocked" "${C_RED}needs confirmed README data ($F_GATE)$C_OFF"
  fi
  echo "  evidence:"
  show_file "$(evidence_path "$dir" "$F_ID")" 14
}

mode_review() {
  local r dir kb ids=() id n=0 total approved=0 skipped=0 appr low_all_mod=""
  guard_linux
  state_init || return 1
  r=$(latest_run)
  dir="$CPKIT_STATE/runs/$r"
  if [ -z "$r" ] || [ ! -s "$dir/findings.tsv" ]; then ui_err "no findings to review: run 'cpkit audit' first"; return 1; fi
  cfg_load
  modules_load || return 1
  kb="$CPKIT_STATE/score/kb.tsv"
  appr="$dir/approvals.tsv"
  mapfile -t ids < <(findings_sorted "$dir/findings.tsv" "$kb" | awk -F'\t' '$8 != "none" { print $1 }')
  total=${#ids[@]}
  if [ "$total" -eq 0 ]; then ui_info "no fixable findings; see 'cpkit report' for report-only items"; return 0; fi
  if [ -s "$appr" ]; then
    ask_yn "An approvals file already exists for this audit. Start over?" n || return 0
  fi
  printf '#machine=%s\taudit=%s\tcfgsha=%s\n' "$(machine_id)" "$r" "$(sha_file "$CFG_FILE")" > "$appr"

  ui_title "Review: $total fixable findings (audit $r)"
  echo "  a = approve    s = skip    d = full evidence    L = approve all remaining LOW-risk policy items in this module    q = save and quit"
  echo "  Nothing is changed now. Approved items are applied later by 'cpkit apply'."
  for id in "${ids[@]}"; do
    n=$((n + 1))
    finding_get "$dir/findings.tsv" "$id" || continue
    if [ -n "$low_all_mod" ] && [ "$F_MOD" = "$low_all_mod" ] && [ "$F_RISK" = "low" ] && [ "$F_CLASS" = "policy" ] \
       && [ "$F_UNDO" = "auto" ] && gate_ok "$F_GATE"; then
      printf '%s\n' "$id" >> "$appr"; approved=$((approved + 1))
      printf '  auto-approved (low risk, reversible): %s\n' "$F_TITLE"
      continue
    fi
    review_show "$dir" "$n" "$total"
    while :; do
      ask_key "  [a]pprove [s]kip [d]etails [L]ow-risk-all [q]uit:" "asdLq" || { REPLY_KEY=q; }
      case "$REPLY_KEY" in
        d) show_file "$(evidence_path "$dir" "$F_ID")" 200; continue ;;
        a)
          if [ "$F_GATE" != "none" ] && ! gate_ok "$F_GATE"; then
            ui_warn "cannot approve: this fix needs confirmed README data ($F_GATE). Run 'cpkit config confirm'."
            skipped=$((skipped + 1)); break
          fi
          if [ "$F_RISK" = "high" ] || [ "$F_UNDO" = "manual" ]; then
            ask_typed "  High risk or not automatically reversible. Type 'approve' to confirm:" approve || { ui_info "skipped"; skipped=$((skipped + 1)); break; }
          fi
          printf '%s\n' "$id" >> "$appr"; approved=$((approved + 1)); break ;;
        L) low_all_mod=$F_MOD
           if [ "$F_RISK" = "low" ] && [ "$F_CLASS" = "policy" ] && [ "$F_UNDO" = "auto" ] && gate_ok "$F_GATE"; then
             printf '%s\n' "$id" >> "$appr"; approved=$((approved + 1))
           else
             ui_info "this item is not low-risk policy; skipped (later low-risk items in '$F_MOD' will be approved)"
             skipped=$((skipped + 1))
           fi
           break ;;
        s) skipped=$((skipped + 1)); break ;;
        q) break 2 ;;
      esac
    done
  done
  ui_title "Review saved"
  ui_kv "approved" "$approved"
  ui_kv "skipped" "$skipped"
  ui_kv "file" "$appr"
  ui_info "Report-only findings (no automatic fix) are listed in 'cpkit report'."
  ui_info "Next: 'cpkit apply' (or 'cpkit apply --measured' to record the score after each fix)."
}
