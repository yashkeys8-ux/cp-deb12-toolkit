# shellcheck shell=bash
# verify.sh - independent verification. Re-runs every detector from scratch and
# reports, for each finding the journal says was fixed, whether it is still
# detected. It does not trust the fixer's own return code. Read-only.

_title_for() {
  local id=$1 f t
  for f in $(ls -1t "$CPKIT_STATE"/runs/*/findings.tsv 2>/dev/null); do
    t=$(awk -F'\t' -v i="$id" '$1 == i { print $10; exit }' "$f")
    if [ -n "$t" ]; then printf '%s' "$t"; return 0; fi
  done
  printf '%s' "$id"
}

verify_run() {
  local vdir="$TMPD/verify" ids=() id jid fid fixed=0 still=0 now
  [ -r "$JOURNAL" ] || { ui_info "nothing has been applied yet"; return 0; }
  while IFS=$'\t' read -r _ts _run jid fid _rest; do
    case "$fid" in manual|users.manual:*) continue ;; esac
    if jr_is_rolled "$jid"; then continue; fi
    in_list "$fid" "${ids[@]}" || ids+=("$fid")
  done < "$JOURNAL"
  if [ "${#ids[@]}" -eq 0 ]; then ui_info "no applied (and not rolled back) fixes to verify"; return 0; fi
  ui_info "re-running all detectors (read-only)"
  CPKIT_QUIET=1 run_detect "$vdir"
  now=$(date +%s)
  ui_title "Verification"
  for id in "${ids[@]}"; do
    if grep -q "^$id$TAB" "$vdir/findings.tsv"; then
      printf '  %sSTILL DETECTED%s  %s\n' "$C_RED" "$C_OFF" "$(_title_for "$id")"
      printf '%s\t%s\tstill\n' "$now" "$id" >> "$CPKIT_STATE/score/verify.tsv"
      still=$((still + 1))
    else
      printf '  %sfixed%s           %s\n' "$C_GRN" "$C_OFF" "$(_title_for "$id")"
      printf '%s\t%s\tfixed\n' "$now" "$id" >> "$CPKIT_STATE/score/verify.tsv"
      fixed=$((fixed + 1))
    fi
  done
  echo
  ui_kv "fixed" "$fixed"
  ui_kv "still detected" "$still"
  echo "  'fixed' means the detector no longer finds the condition. It does not prove the"
  echo "  scoring engine awarded points; record the score to learn that."
  echo "  Always confirm by hand that you can still log in and that required services work."
}

mode_verify() {
  guard_linux
  state_init || return 1
  cfg_load
  modules_load || return 1
  verify_run
}
