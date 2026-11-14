# shellcheck shell=bash
# audit.sh - read-only discovery. Writes only inside the toolkit state directory.

report_write() {
  local dir=$1 f="$1/report.txt" id type mod class tier risk gate fixer undo title evsum args cur=""
  {
    echo "cpkit audit report"
    echo "run:      $RUNID"
    echo "host:     $(hostname)   os: $(os_field PRETTY_NAME)"
    echo "date:     $(date '+%F %T')"
    if cfg_confirmed; then
      echo "config:   CONFIRMED (you=$CFG_YOU, ${#CFG_ADMINS[@]} admins, ${#CFG_USERS[@]} users, required: ${CFG_REQUIRED[*]:-none})"
    else
      echo "config:   NOT CONFIRMED - README-dependent checks (accounts, services, packages, firewall) were limited"
    fi
    echo "findings: $(findings_count "$dir/findings.tsv")"
    echo
    echo "Scoring basis: T1 verified on your images | T2 on another image's scoring report |"
    echo "               T3 claimed by the tr2 script (unverified) | T4 hypothetical"
    echo "Class:         malicious = strong indicator | suspicious = needs your judgement | policy = configuration"
    echo
    while IFS=$'\t' read -r id type mod class tier risk gate fixer undo title evsum args; do
      [ -n "$id" ] || continue
      if [ "$mod" != "$cur" ]; then echo; echo "=== $mod ==="; cur=$mod; fi
      printf '[T%s %-10s fix-risk:%-4s] %s\n' "$tier" "$class" "$risk" "$title"
      printf '      id: %s   fix: %s   undo: %s\n' "$id" "$fixer" "$undo"
      sed -n '1,12p' "$(evidence_path "$dir" "$id")" 2>/dev/null | sed 's/^/      | /'
    done < <(sort -t "$TAB" -k3,3 -k5,5n -s "$dir/findings.tsv")
    echo
    echo "=== inventory (context, not findings) ==="
    cat "$dir/inventory.txt" 2>/dev/null
  } > "$f"
}

audit_summary() {
  local dir=$1
  ui_title "Audit summary"
  awk -F'\t' '
    { m[$3]++; c[$4]++; t[$5]++; if ($8 != "none") fx++ }
    END {
      printf "  total findings: %d   (fixable by the toolkit: %d)\n", NR, fx
      printf "  by class:  malicious %d   suspicious %d   policy %d\n", c["malicious"], c["suspicious"], c["policy"]
      printf "  by basis:  T2 %d   T3 %d   T4 %d\n", t[2], t[3], t[4]
      printf "  by module:"; for (k in m) printf " %s=%d", k, m[k]; printf "\n"
    }' "$dir/findings.tsv"
  ui_kv "report" "$dir/report.txt"
}

mode_audit() {
  guard_linux
  state_init || return 1
  if ! guard_is_debian12; then ui_warn "this is not Debian 12 ($(os_field PRETTY_NAME)); audit results may be inaccurate"; fi
  cfg_load || ui_warn "no configuration: run 'cpkit readme <file>' so account and service checks can work"
  if [ "$CFG_LOADED" = "1" ] && ! cfg_confirmed; then ui_warn "configuration is not confirmed; README-dependent findings are suppressed"; fi
  modules_load || { ui_err "module registry has errors; aborting"; return 1; }
  RUN_DIR="$CPKIT_STATE/runs/$RUNID"
  run_detect "$RUN_DIR" "$@" || return 1
  report_write "$RUN_DIR"
  printf '%s\n' "$RUNID" > "$CPKIT_STATE/runs/LATEST"
  audit_summary "$RUN_DIR"
  ui_info "Next: 'cpkit report' to read it, 'cpkit review' to approve fixes."
}

mode_report() {
  local r
  guard_linux
  require_root || return 1
  r=$(latest_run)
  if [ -z "$r" ] || [ ! -r "$CPKIT_STATE/runs/$r/report.txt" ]; then echo "no audit yet: run 'cpkit audit'" >&2; return 1; fi
  if have less && [ -t 1 ]; then less -R "$CPKIT_STATE/runs/$r/report.txt"; else cat "$CPKIT_STATE/runs/$r/report.txt"; fi
}

mode_status() {
  local r n=0
  guard_linux
  require_root || return 1
  ui_title "cpkit $CPKIT_VERSION status"
  ui_kv "os" "$(os_field PRETTY_NAME)"
  ui_kv "state dir" "$CPKIT_STATE"
  if cfg_load; then
    if cfg_confirmed; then ui_kv "config" "confirmed"; else ui_kv "config" "present, NOT confirmed (${#CFG_PROBLEMS[@]} problem(s))"; fi
  else
    ui_kv "config" "none"
  fi
  r=$(latest_run)
  if [ -n "$r" ]; then
    ui_kv "last audit" "$r ($(findings_count "$CPKIT_STATE/runs/$r/findings.tsv") findings)"
    if [ -r "$CPKIT_STATE/runs/$r/approvals.tsv" ]; then
      ui_kv "approved" "$(grep -vc '^#' "$CPKIT_STATE/runs/$r/approvals.tsv")"
    fi
  else
    ui_kv "last audit" "none"
  fi
  if [ -r "$JOURNAL" ]; then n=$(wc -l < "$JOURNAL" | tr -d ' '); fi
  ui_kv "journal entries" "$n"
  if [ -e "$CPKIT_STATE/pam/IN_PROGRESS" ]; then
    ui_err "A PAM change was interrupted. Restore with: sh $(cat "$CPKIT_STATE/pam/IN_PROGRESS")/restore.sh"
  fi
}
