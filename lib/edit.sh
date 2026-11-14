# shellcheck shell=bash
# edit.sh - pure text transforms (input file -> output file). Nothing here
# touches the live system; fixers.sh installs the results with backups.

# line_sha TEXT: sha256 of one line's exact content
line_sha() { printf '%s' "$1" | sha256sum | cut -c1-64; }

# active_lines FILE: "N:line" for every line that is not blank or a # comment
active_lines() { grep -nvE '^[[:space:]]*(#|$)' -- "$1" 2>/dev/null; }

# kv_edit IN OUT STYLE KEY VALUE [SCOPE] [COMMENTCHAR]
#   STYLE  eq "k=v" | eqsp "k = v" | sp "k v" | tab "k<TAB>v"
#   SCOPE  ""            whole file
#          "[section]"   ini section (created at end of file if missing)
#          "@prematch"   sshd_config: only before the first Match block
# Replaces the first active occurrence, disables later active duplicates,
# else uncomments the first commented occurrence, else inserts.
kv_edit() {
  local in=$1 out=$2 style=$3 key=$4 val=$5 scope=${6:-} cc=${7:-#}
  if [ "$scope" = "-" ]; then scope=""; fi
  KV_VAL="$val" awk -v style="$style" -v key="$key" -v scope="$scope" -v cc="$cc" '
    function ltrim(s) { sub(/^[ \t]+/, "", s); return s }
    BEGIN { lk = tolower(key); n = 0; val = ENVIRON["KV_VAL"] }
    { L[++n] = $0 }
    END {
      if (style == "eq") nl = key "=" val
      else if (style == "eqsp") nl = key " = " val
      else if (style == "tab") nl = key "\t" val
      else nl = key " " val
      insec = (scope == "" || scope == "@prematch") ? 1 : 0
      done = 0; firstc = 0; secline = 0; matchline = 0; lscope = tolower(scope)
      for (i = 1; i <= n; i++) {
        t = ltrim(L[i])
        if (scope == "@prematch") {
          if (tolower(t) ~ /^match[ \t]/) { if (!matchline) matchline = i; insec = 0 }
        } else if (scope != "") {
          if (substr(t, 1, 1) == "[") {
            tt = tolower(t); sub(/[ \t]+$/, "", tt)
            insec = (tt == lscope)
            if (insec && !secline) secline = i
          }
        }
        if (!insec) continue
        c = 0
        if (t ~ /^[#;]/ || substr(t, 1, 2) == "//") { c = 1; sub(/^([#;]+|\/\/)[ \t]*/, "", t) }
        tok = t; sub(/[ \t=].*$/, "", tok)
        if (tolower(tok) != lk) continue
        if (!c) {
          if (!done) { L[i] = nl; done = 1 }
          else L[i] = cc " cpkit-disabled-duplicate: " L[i]
        } else if (!firstc) firstc = i
      }
      if (!done && firstc) { L[firstc] = nl; done = 1 }
      for (i = 1; i <= n; i++) {
        if (!done && matchline && i == matchline) { print nl; done = 1 }
        print L[i]
        if (!done && secline && i == secline) { print nl; done = 1 }
      }
      if (!done) {
        if (scope != "" && scope != "@prematch" && !secline) print scope
        print nl
      }
    }' "$in" > "$out"
}

# line_locate FILE LINENO SHA -> LL_N: the line number whose content hashes to
# SHA. Uses LINENO as a hint, then scans (files up to 5000 lines). 3 = absent.
line_locate() {
  local file=$1 n=$2 sha=$3 line i=0
  LL_N=""
  if [[ $n =~ ^[0-9]+$ ]] && [ "$n" -gt 0 ]; then
    line=$(sed -n "${n}p" -- "$file" 2>/dev/null)
    if [ "$(line_sha "$line")" = "$sha" ]; then LL_N=$n; return 0; fi
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    i=$((i + 1))
    [ "$i" -le 5000 ] || return 3
    if [ "$(line_sha "$line")" = "$sha" ]; then LL_N=$i; return 0; fi
  done < "$file"
  return 3
}

# line_edit IN OUT LINENO MODE [NEWTEXT] [COMMENTCHAR]   MODE remove|replace|comment
line_edit() {
  local in=$1 out=$2 n=$3 mode=$4 new=${5:-} cc=${6:-#}
  LE_NEW="$new" awk -v n="$n" -v mode="$mode" -v cc="$cc" '
    NR == n {
      if (mode == "remove") next
      if (mode == "replace") { print ENVIRON["LE_NEW"]; next }
      if (mode == "comment") { print cc " cpkit-disabled: " $0; next }
    }
    { print }' "$in" > "$out"
}

# yaml_item_remove IN OUT LINENO: remove one list item ("- x") and, if its
# parent key then has no items left, the parent key line as well.
yaml_item_remove() {
  awk -v n="$3" '
    function ind(s,   t) { t = s; sub(/[^ ].*$/, "", t); return length(t) }
    { L[NR] = $0 }
    END {
      total = NR; drop[n] = 1; ti = ind(L[n]); parent = 0
      # continuation lines of a multi-line item go with it
      for (i = n + 1; i <= total; i++) {
        if (L[i] ~ /^[ ]*$/) break
        if (ind(L[i]) > ti) drop[i] = 1; else break
      }
      for (i = n - 1; i >= 1; i--) {
        if (L[i] ~ /^[ ]*$/ || L[i] ~ /^[ ]*#/) continue
        if (ind(L[i]) < ti || (ind(L[i]) == ti && L[i] !~ /^[ ]*-/)) { parent = i; break }
      }
      if (parent && L[parent] ~ /:[ ]*$/) {
        others = 0; pi = ind(L[parent])
        for (i = parent + 1; i <= total; i++) {
          if (i in drop) continue
          if (L[i] ~ /^[ ]*$/ || L[i] ~ /^[ ]*#/) continue
          if (ind(L[i]) < pi || (ind(L[i]) == pi && L[i] !~ /^[ ]*-/)) break
          if (ind(L[i]) == pi && i > parent && L[i] ~ /^[ ]*-/ && ti > pi) break
          others++
        }
        if (others == 0) drop[parent] = 1
      }
      for (i = 1; i <= total; i++) if (!(i in drop)) print L[i]
    }' "$1" > "$2"
}
