# shellcheck shell=bash
# score.sh - practice score tracker. Stores only what the operator types in.
# It never invents a score and never claims a fix earned points unless the
# recorded evidence supports it.
#
# Files in $CPKIT_STATE/score:
#   snapshots.tsv  snapid  epoch  score  label
#   items/<snapid> scored-item / penalty lines pasted from the scoring report
#   events.tsv     epoch  run  finding  type  fix-summary  result
#   verify.tsv     epoch  finding  fixed|still
#   kb.tsv         type  confirmed  attributed  shared  loss  noeffect  last-points

SCORE_DIR="$CPKIT_STATE/score"

# score_event FINDING TYPE SUMMARY RESULT(applied|failed|absent|rolledback)
score_event() {
  [ -d "$SCORE_DIR" ] || return 0
  clean_field "$3" 200
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "$RUNID" "$1" "$2" "$CF" "$4" >> "$SCORE_DIR/events.tsv"
}

# score_snapshot LABEL: prompt for the current score and (optionally) the scored-item lines
score_snapshot() {
  local label=${1:-manual} score snap line n=0
  have_tty || return 0
  ask_line "  Current score from the scoring report (number, or Enter to skip):" || return 0
  score=$REPLY_LINE
  if [ -z "$score" ]; then ui_info "no score recorded for this step"; return 0; fi
  if ! [[ $score =~ ^[0-9]+$ ]]; then ui_warn "'$score' is not a whole number; not recorded"; return 1; fi
  snap="s$(date +%s)-$$-$RANDOM"
  clean_field "$label" 120
  printf '%s\t%s\t%s\t%s\n' "$snap" "$(date +%s)" "$score" "$CF" >> "$SCORE_DIR/snapshots.tsv"
  echo "  Optional: paste the scored-item and penalty lines from the report, one per line."
  echo "  Finish with an empty line (or just press Enter to skip)."
  : > "$SCORE_DIR/items/$snap"
  while IFS= read -r line < /dev/tty; do
    [ -n "$line" ] || break
    printf '%s\n' "$line" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' >> "$SCORE_DIR/items/$snap"
    n=$((n + 1))
  done
  ui_ok "recorded score $score ($n item line(s))"
}

# score_report: print every interval between snapshots with an attribution verdict, rebuild kb.tsv
score_report() {
  local snaps="$SCORE_DIR/snapshots.tsv" ev="$SCORE_DIR/events.tsv" kbtmp
  local -a sid=() st=() ss=() sl=()
  local a b c d i n delta new newcount verdict types t e_ts e_run e_fid e_type e_sum e_res nev
  local -A K_CONF=() K_ATTR=() K_SHARE=() K_LOSS=() K_NONE=() K_PTS=()
  if [ ! -s "$snaps" ]; then ui_info "no scores recorded yet: use 'cpkit score add'"; return 0; fi
  while IFS=$'\t' read -r a b c d; do
    sid+=("$a"); st+=("$b"); ss+=("$c"); sl+=("$d")
  done < <(sort -t "$TAB" -k2,2n "$snaps")
  n=${#sid[@]}
  ui_title "Score history ($n snapshot(s))"
  printf '  %-20s score %s   (%s)\n' "$(date -d "@${st[0]}" '+%F %T' 2>/dev/null)" "${ss[0]}" "${sl[0]}"
  for ((i = 1; i < n; i++)); do
    delta=$(( ss[i] - ss[i - 1] ))
    types=(); nev=0
    ui_hr
    printf '  %-20s score %s   delta %+d   (%s)\n' "$(date -d "@${st[i]}" '+%F %T' 2>/dev/null)" "${ss[i]}" "$delta" "${sl[i]}"
    if [ -r "$ev" ]; then
      while IFS=$'\t' read -r e_ts e_run e_fid e_type e_sum e_res; do
        [ "$e_res" = "applied" ] || [ "$e_res" = "rolledback" ] || continue
        if [ "$e_ts" -gt "${st[i - 1]}" ] && [ "$e_ts" -le "${st[i]}" ]; then
          nev=$((nev + 1)); types+=("$e_type")
          printf '      %s: %s  [%s]\n' "$e_res" "$e_sum" "$e_fid"
        fi
      done < "$ev"
    fi
    new=""
    if [ -s "$SCORE_DIR/items/${sid[i]}" ]; then
      new=$(comm -13 <(sort -u "$SCORE_DIR/items/${sid[i - 1]}" 2>/dev/null) <(sort -u "$SCORE_DIR/items/${sid[i]}"))
    fi
    newcount=0
    if [ -n "$new" ]; then newcount=$(printf '%s\n' "$new" | grep -c .); printf '%s\n' "$new" | sed 's/^/      new report line: /'; fi

    if [ "$nev" -eq 0 ]; then
      if [ "$delta" -ne 0 ]; then verdict="unexplained change: no toolkit fix in this interval (manual action or scoring delay)"
      else verdict="no fixes, no change"; fi
    elif [ "$nev" -eq 1 ]; then
      t=${types[0]}
      if [ "$delta" -gt 0 ] && [ "$newcount" -ge 1 ]; then
        verdict="CONFIRMED GAIN: one fix, +$delta, and $newcount new scored line(s)"
        K_CONF[$t]=$(( ${K_CONF[$t]:-0} + 1 )); K_PTS[$t]=$delta
      elif [ "$delta" -gt 0 ]; then
        verdict="attributed, unconfirmed: one fix and +$delta, but no scored line was pasted to match it"
        K_ATTR[$t]=$(( ${K_ATTR[$t]:-0} + 1 )); K_PTS[$t]=$delta
      elif [ "$delta" -lt 0 ]; then
        verdict="LOSS: one fix and $delta. Consider 'cpkit rollback --finding <id>' and re-check the README"
        K_LOSS[$t]=$(( ${K_LOSS[$t]:-0} + 1 ))
      else
        verdict="no observed effect (the engine may lag; re-record later before concluding)"
        K_NONE[$t]=$(( ${K_NONE[$t]:-0} + 1 ))
      fi
    else
      verdict="shared, uncertain: $nev fixes in this interval, delta $delta cannot be assigned to one of them"
      for t in "${types[@]}"; do K_SHARE[$t]=$(( ${K_SHARE[$t]:-0} + 1 )); done
    fi
    printf '      %s=> %s%s\n' "$C_BLD" "$verdict" "$C_OFF"
  done

  kbtmp=$(mk_tmp) || return 1
  for t in "${!K_CONF[@]}" "${!K_ATTR[@]}" "${!K_SHARE[@]}" "${!K_LOSS[@]}" "${!K_NONE[@]}"; do
    printf '%s\n' "$t"
  done | sort -u | while IFS= read -r t; do
    [ -n "$t" ] || continue
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$t" "${K_CONF[$t]:-0}" "${K_ATTR[$t]:-0}" "${K_SHARE[$t]:-0}" \
      "${K_LOSS[$t]:-0}" "${K_NONE[$t]:-0}" "${K_PTS[$t]:--}"
  done > "$kbtmp"
  cat -- "$kbtmp" > "$SCORE_DIR/kb.tsv"
  rm -f -- "$kbtmp"
  # rows imported from other practice images are kept separately and merged in
  if [ -r "$SCORE_DIR/kb-imported.tsv" ]; then cat "$SCORE_DIR/kb-imported.tsv" >> "$SCORE_DIR/kb.tsv"; fi

  if [ -s "$SCORE_DIR/kb.tsv" ]; then
    ui_h2 "Fix types ranked by evidence (used to order future reviews)"
    { printf 'TYPE\tCONFIRMED\tATTRIBUTED\tSHARED\tLOSS\tNO-EFFECT\tLAST-DELTA\n'
      sort -t "$TAB" -k2,2nr -k3,3nr "$SCORE_DIR/kb.tsv"; } | ui_table
    echo "  Only CONFIRMED counts promote a fix type to tier 1. Point values are what you entered, on your images."
  fi
}

mode_score() {
  local sub=${1:-report} f
  guard_linux
  state_init || return 1
  case "$sub" in
    add) score_snapshot "${2:-manual entry}" ;;
    report) score_report ;;
    events) if [ -r "$SCORE_DIR/events.tsv" ]; then { printf 'EPOCH\tRUN\tFINDING\tTYPE\tFIX\tRESULT\n'; cat "$SCORE_DIR/events.tsv"; } | ui_table; fi ;;
    export)
      f=${2:-}
      [ -n "$f" ] || { echo "usage: cpkit score export <file>" >&2; return 1; }
      score_report >/dev/null
      if [ -s "$SCORE_DIR/kb.tsv" ]; then cat "$SCORE_DIR/kb.tsv" > "$f" && ui_ok "knowledge base written to $f"; else ui_info "nothing to export yet"; fi ;;
    import)
      f=${2:-}
      [ -r "$f" ] || { echo "usage: cpkit score import <file>" >&2; return 1; }
      # keep only well-formed rows: type + six fields, counts numeric
      awk -F'\t' 'NF == 7 && $1 ~ /^[a-z0-9_]+\.[a-z0-9_]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/' "$f" \
        | tee -a "$SCORE_DIR/kb-imported.tsv" >> "$SCORE_DIR/kb.tsv"
      ui_ok "imported; these rows only reorder the review queue" ;;
    *) echo "usage: cpkit score [add [label] | report | events | export FILE | import FILE]" >&2; return 1 ;;
  esac
}
