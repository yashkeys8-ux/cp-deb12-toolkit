# shellcheck shell=bash
# findings.sh - finding-type registry and finding emission.
#
# A finding TYPE must declare class, scoring tier, fix risk, config gate, fixer
# and undo kind, or the registry rejects it. A finding INSTANCE is one row:
#   id  type  module  class  tier  risk  gate  fixer  undo  title  evidence-summary  args
# Fields are tab-separated and never empty ("-" placeholder); fixer arguments
# are joined with the unit separator (0x1f).

declare -gA T_MOD=() T_CLASS=() T_TIER=() T_RISK=() T_GATE=() T_FIXER=() T_UNDO=() T_DESC=()
declare -gA EMITTED=()
REGISTRY_ERRORS=0
CUR_MOD=""
FINDINGS_OUT=""
INVENTORY_OUT=""
EVID_DIR=""

# deftype TYPE CLASS TIER RISK GATE FIXER UNDO DESCRIPTION
#   CLASS  malicious | suspicious | policy
#   TIER   2 write-up confirmed | 3 claimed by tr2 script | 4 hypothetical   (1 is set only from score data)
#   RISK   low | med | high   (risk of the FIX to required functionality)
#   GATE   none | users | services   (which confirmed README data the fix needs)
#   FIXER  function name, or none for report-only
#   UNDO   auto | partial | manual | none
deftype() {
  local t=${1:-} class=${2:-} tier=${3:-} risk=${4:-} gate=${5:-} fixer=${6:-} undo=${7:-} desc=${8:-}
  local bad=""
  [[ $t =~ ^[a-z0-9_]+\.[a-z0-9_]+$ ]] || bad="type name"
  case "$class" in malicious|suspicious|policy) ;; *) bad="class" ;; esac
  case "$tier" in 2|3|4) ;; *) bad="tier" ;; esac
  case "$risk" in low|med|high) ;; *) bad="risk" ;; esac
  case "$gate" in none|users|services) ;; *) bad="gate" ;; esac
  case "$undo" in auto|partial|manual|none) ;; *) bad="undo" ;; esac
  [[ $fixer =~ ^(none|fxm?_[a-z0-9_]+)$ ]] || bad="fixer"
  if [ "$fixer" = "none" ] && [ "$undo" != "none" ]; then bad="undo (report-only types use none)"; fi
  if [ "$fixer" != "none" ] && [ "$undo" = "none" ]; then bad="undo (fixable types must declare one)"; fi
  [ -n "$desc" ] || bad="description"
  [ -z "${T_CLASS[$t]:-}" ] || bad="duplicate definition"
  if [ -n "$bad" ]; then
    echo "registry: rejected type '$t': invalid $bad" >&2
    REGISTRY_ERRORS=$((REGISTRY_ERRORS + 1))
    return 1
  fi
  T_MOD[$t]=$CUR_MOD; T_CLASS[$t]=$class; T_TIER[$t]=$tier; T_RISK[$t]=$risk
  T_GATE[$t]=$gate; T_FIXER[$t]=$fixer; T_UNDO[$t]=$undo; T_DESC[$t]=$desc
  return 0
}

# registry_check: every declared fixer must be a defined function
registry_check() {
  local t f
  for t in "${!T_FIXER[@]}"; do
    f=${T_FIXER[$t]}
    [ "$f" = "none" ] && continue
    if ! declare -F "$f" >/dev/null; then
      echo "registry: type '$t' names fixer '$f' which is not defined" >&2
      REGISTRY_ERRORS=$((REGISTRY_ERRORS + 1))
    fi
  done
  [ "$REGISTRY_ERRORS" -eq 0 ]
}

# emit TYPE KEY TITLE EVIDENCE [FIXER-ARG...]
# Per-instance overrides (prefix the call): EMIT_CLASS EMIT_TIER EMIT_RISK EMIT_FIXER EMIT_UNDO
emit() {
  local t=$1 key=$2 title=$3 ev=${4:-}
  local id class tier risk gate fixer undo args="" i=0 a evsum
  if [ "$#" -ge 4 ]; then shift 4; else shift "$#"; fi
  if [ -z "${T_CLASS[$t]:-}" ]; then echo "emit: unregistered type '$t'" >&2; return 1; fi
  id="$t:$(sha_str "$t|$key" | cut -c1-10)"
  if [ -n "${EMITTED[$id]:-}" ]; then return 0; fi
  EMITTED[$id]=1
  class=${EMIT_CLASS:-${T_CLASS[$t]}}
  tier=${EMIT_TIER:-${T_TIER[$t]}}
  risk=${EMIT_RISK:-${T_RISK[$t]}}
  gate=${T_GATE[$t]}
  fixer=${EMIT_FIXER:-${T_FIXER[$t]}}
  undo=${EMIT_UNDO:-${T_UNDO[$t]}}
  if [ "$fixer" != "none" ] && ! declare -F "$fixer" >/dev/null; then
    echo "emit: fixer '$fixer' for '$t' is not defined; recording as report-only" >&2
    fixer=none; undo=none
  fi
  for a in "$@"; do
    clean_arg "$a"
    if [ "$i" -gt 0 ]; then args+=$US; fi
    args+=$CF
    i=$((i + 1))
  done
  if [ "$i" -eq 0 ]; then args="-"; fi
  clean_field "$title" 160; title=$CF
  clean_field "$ev" 200; evsum=$CF
  printf '%s\n' "$ev" > "$EVID_DIR/${id//[:\/]/_}.txt"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$id" "$t" "${T_MOD[$t]}" "$class" "$tier" "$risk" "$gate" "$fixer" "$undo" "$title" "$evsum" "$args" >> "$FINDINGS_OUT"
}

# emit_line TYPE TITLE FILE LINENO LINE [EXTRA-EVIDENCE] [EXTRA-ARG...]
# For findings that are one line of one file. Fixer args: file, lineno, line-sha, extras.
emit_line() {
  local t=$1 title=$2 file=$3 n=$4 line=$5 extra=${6:-} sha
  if [ "$#" -ge 6 ]; then shift 6; else shift "$#"; fi
  sha=$(line_sha "$line")
  emit "$t" "$file|$sha" "$title" "$file:$n: $line${extra:+
$extra}" "$file" "$n" "$sha" "$@"
}

# emit_vline TYPE TITLE FILE LINENO LINE KIND PRIMITIVE [EXTRA-ARG...]
# One-line finding whose fix goes through fxm_validated (edit, validate the
# service config, reload, revert on failure).
# Fixer args: kind, primitive, file, lineno, line-sha, extras.
emit_vline() {
  local t=$1 title=$2 file=$3 n=$4 line=$5 kind=$6 prim=$7 sha
  shift 7
  sha=$(line_sha "$line")
  emit "$t" "$file|$sha" "$title" "$file:$n: $line" "$kind" "$prim" "$file" "$n" "$sha" "$@"
}

# inv SECTION TEXT: inventory note for the report (not a finding)
inv() {
  printf '[%s] %s\n' "$1" "$2" >> "$INVENTORY_OUT"
}

evidence_path() { printf '%s/evidence/%s.txt' "$1" "${2//[:\/]/_}"; }

# finding_get FILE ID -> F_* variables
finding_get() {
  local line
  line=$(awk -F'\t' -v i="$2" '$1 == i { print; exit }' "$1" 2>/dev/null)
  [ -n "$line" ] || return 1
  IFS=$'\t' read -r F_ID F_TYPE F_MOD F_CLASS F_TIER F_RISK F_GATE F_FIXER F_UNDO F_TITLE F_EVSUM F_ARGS <<< "$line"
  F_ARGV=()
  if [ "$F_ARGS" != "-" ]; then IFS=$US read -r -a F_ARGV <<< "$F_ARGS"; fi
  return 0
}

# findings_sorted FILE [KBFILE]: rows ordered by evidence tier, class, fix risk.
# Types with a confirmed gain in the score knowledge base are promoted to tier 1.
findings_sorted() {
  local kb=${2:-/dev/null}
  [ -r "$kb" ] || kb=/dev/null
  awk -F'\t' -v OFS='\t' -v KB="$kb" '
    BEGIN {
      while ((getline l < KB) > 0) { split(l, k, "\t"); if (k[2] + 0 > 0) conf[k[1]] = 1 }
      cr["malicious"] = 0; cr["suspicious"] = 1; cr["policy"] = 2
      rr["low"] = 0; rr["med"] = 1; rr["high"] = 2
    }
    { tier = $5; if ($2 in conf) { tier = 1; $5 = 1 }
      print tier, cr[$4], rr[$6], $0 }' "$1" \
  | sort -t "$TAB" -k1,1n -k2,2n -k3,3n -s | cut -f4-
}

findings_count() { if [ -s "$1" ]; then wc -l < "$1" | tr -d ' '; else echo 0; fi; }
