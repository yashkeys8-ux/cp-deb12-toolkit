# shellcheck shell=bash
# 90_forensics.sh - READ-ONLY investigation helpers. This module registers no
# finding types and contains no fixers. It never writes to a Forensics Question
# file, never moves evidence, and only writes its own notes into the toolkit
# state directory. Use it BEFORE applying fixes that quarantine files.

mod_forensics_note() { :; }

FX_OUT=""

_f_h() { printf '\n%s### %s%s\n' "$C_BLD" "$*" "$C_OFF"; }

forensics_questions() {
  local f found=0
  _f_h "Forensics question files (read-only)"
  for f in /home/*/Desktop/*orensic* /root/Desktop/*orensic* /home/*/*orensic*; do
    [ -f "$f" ] || continue
    found=1
    printf '%s--- %s%s\n' "$C_CYN" "$f" "$C_OFF"
    sed 's/^/    /' "$f"
  done
  [ "$found" = "1" ] || echo "  none found under /home/*/Desktop"
  echo "  Answer these by hand in the file. The toolkit never edits them."
}

forensics_hidden() {
  _f_h "Hidden files and directories outside home directories (not shipped by any package)"
  find /usr /var /opt /srv /etc /tmp /boot -xdev \( -path /var/lib/docker -o -path "$CPKIT_STATE" -o -path /var/cache -o -path /usr/share \) -prune \
       -o -name '.?*' ! -name '.placeholder' ! -name '.pwd.lock' ! -name '.updated' ! -name '.gitignore' ! -name '.build-id' -print 2>/dev/null \
    | not_owned_filter | head -n 150 | sed 's/^/  /'
  _f_h "Files with suggestive names (note, hint, secret, pass, flag, key, backup) not shipped by a package"
  find / \( "${FIND_PRUNE[@]}" -o -path /usr/share -o -path /usr/lib -o -path /var/cache -o -name .cache -o -name .mozilla -o -name .config \) -prune \
       -o -type f \( -iname '*note*' -o -iname '*hint*' -o -iname '*secret*' -o -iname '*passw*' -o -iname '*flag*' -o -iname '*.key' \
       -o -iname '*backup*' -o -iname '*stolen*' -o -iname '*loot*' -o -iname '*todo*' \) -print 2>/dev/null \
    | not_owned_filter | head -n 150 | sed 's/^/  /'
  _f_h "Unexpected content under package-manager and system state directories"
  find /var/lib/dpkg /var/lib/apt /var/spool /var/backups -xdev -mindepth 1 -maxdepth 4 \( -type d -o -type f \) 2>/dev/null \
    | not_owned_filter | grep -vE '/var/lib/dpkg/(info|alternatives|updates|triggers|parts|status|available|lock|diversions|statoverride|arch|cmethopt)|/var/lib/apt/(lists|periodic|extended_states|daily_lock|mirrors)|/var/spool/(cron|anacron|cups|mail|rsyslog|postfix|exim4)|/var/backups/(dpkg|apt|alternatives|passwd|shadow|group|gshadow)' \
    | head -n 60 | sed 's/^/  /'
  _f_h "SSH private keys outside ~/.ssh and /etc/ssh"
  grep -rlE --exclude-dir=proc --exclude-dir=sys --exclude-dir=.ssh -e '-----BEGIN (OPENSSH|RSA|EC|DSA) PRIVATE KEY-----' /home /root /opt /srv /var/www /var/lib /tmp 2>/dev/null | head -n 20 | sed 's/^/  /'
}

forensics_magic() {
  local f ext mime want n=0
  _f_h "Files whose content does not match their extension"
  have file || { echo "  'file' is not installed"; return 0; }
  while IFS= read -r f; do
    n=$((n + 1)); [ "$n" -le 4000 ] || break
    ext=$(printf '%s' "${f##*.}" | tr 'A-Z' 'a-z')
    case "$ext" in
      pdf) want='application/pdf' ;;
      png) want='image/png' ;;
      jpg|jpeg) want='image/jpeg' ;;
      gif) want='image/gif' ;;
      zip) want='application/zip' ;;
      mp3) want='audio/mpeg' ;;
      txt|log|md) want='text/' ;;
      *) continue ;;
    esac
    mime=$(file -b --mime-type -- "$f" 2>/dev/null)
    case "$mime" in "$want"*) ;; inode/x-empty) ;; *) printf '  %s   (extension .%s, content %s)\n' "$f" "$ext" "$mime" ;; esac
  done < <(find /home /root /srv /opt /var/www /tmp /var/tmp -xdev -type f -size -50M \( -name .cache -prune -o -print \) 2>/dev/null)
}

forensics_meta() {
  local f=${1:-}
  if [ -z "$f" ] || [ ! -e "$f" ]; then echo "usage: cpkit forensics meta <file>"; return 1; fi
  _f_h "Metadata: $f"
  stat -- "$f" | sed 's/^/  /'
  printf '  sha256: %s\n' "$(sha_file "$f")"
  have file && printf '  type: %s\n' "$(file -b -- "$f")"
  if have exiftool; then
    echo "  exiftool:"; exiftool -a -u -g1 -- "$f" 2>/dev/null | sed -n '1,60p' | sed 's/^/    /'
  else
    echo "  (exiftool not installed; metadata fields such as XMP dc:subject may be visible in the strings below)"
  fi
  case "$(file -b --mime-type -- "$f" 2>/dev/null)" in
    application/zip) echo "  zip listing:"; unzip -l -- "$f" 2>/dev/null | sed 's/^/    /'; unzip -z -- "$f" 2>/dev/null | sed -n '2,5p' | sed 's/^/    comment: /' ;;
  esac
  echo "  printable strings (first 60):"
  if have strings; then strings -n 6 -- "$f" | sed -n '1,60p' | sed 's/^/    /'
  else tr -c '[:print:]' '\n' < "$f" | grep -E '.{6,}' | sed -n '1,60p' | sed 's/^/    /'; fi
  echo "  last 64 bytes (data appended after the end of an image shows up here):"
  tail -c 64 -- "$f" | od -A x -t x1z | sed 's/^/    /'
}

forensics_authlog() {
  local src
  _f_h "Failed SSH logins"
  if ls /var/log/auth.log* >/dev/null 2>&1; then
    src=$(zcat -f /var/log/auth.log* 2>/dev/null)
  else
    src=$(journalctl --no-pager -q -t sshd 2>/dev/null)
    echo "  (no /var/log/auth.log; using the systemd journal)"
  fi
  echo "  by source address:"
  printf '%s\n' "$src" | grep -E 'Failed password|Invalid user|authentication failure' \
    | grep -oE 'from [0-9a-fA-F:.]+|rhost=[0-9a-fA-F:.]+' | sed -E 's/^(from |rhost=)//' | sort | uniq -c | sort -rn | sed -n '1,15p' | sed 's/^/    /'
  echo "  by target account:"
  printf '%s\n' "$src" | grep -E 'Failed password' | sed -E 's/.*Failed password for (invalid user )?([^ ]+) .*/\2/' | sort | uniq -c | sort -rn | sed -n '1,15p' | sed 's/^/    /'
  echo "  accepted logins:"
  printf '%s\n' "$src" | grep -E 'Accepted (password|publickey)' | sed -E 's/.*Accepted ([a-z]+) for ([^ ]+) from ([^ ]+).*/\2 from \3 (\1)/' | sort | uniq -c | sort -rn | sed -n '1,15p' | sed 's/^/    /'
  echo "  sudo commands (last 15):"
  printf '%s\n' "$src" | grep -E 'sudo:.*COMMAND=' | tail -n 15 | cut -c1-220 | sed 's/^/    /'
}

forensics_web() {
  local r f
  _f_h "Web roots: every file, including hidden ones"
  while IFS= read -r r; do
    printf '  %s[%s]%s\n' "$C_CYN" "$r" "$C_OFF"
    find "$r" -xdev -type f 2>/dev/null | head -n 200 | sed 's/^/    /'
    echo "    HTML comments:"
    grep -rnoE --include='*.html' --include='*.htm' --include='*.php' '<!--.{0,160}' "$r" 2>/dev/null | head -n 30 | sed 's/^/      /'
    echo "    files with runs of whitespace-only lines (possible whitespace-encoded data; try: cpkit forensics decode ws <file>):"
    for f in $(find "$r" -xdev -type f \( -name '*.html' -o -name '*.htm' -o -name '*.txt' \) 2>/dev/null | head -n 200); do
      if [ "$(grep -cE '^[ 	]{7,8}$' "$f" 2>/dev/null)" -ge 4 ]; then printf '      %s\n' "$f"; fi
    done
    echo "    file names that read as a word backwards:"
    find "$r" -xdev -type f 2>/dev/null | while IFS= read -r f; do
      printf '      %s  ->  %s\n' "${f##*/}" "$(printf '%s' "${f##*/}" | sed 's/\.[^.]*$//' | rev)"
    done | head -n 40
  done < <(_web_roots)
}

forensics_git() {
  local d
  _f_h "Git repositories and secrets in their history"
  have git || { echo "  git is not installed"; return 0; }
  echo "  note: git reads the repository's own config; hooks, pager and fsmonitor are disabled for these commands"
  while IFS= read -r d; do
    d=${d%/.git}
    printf '  %s[%s]%s\n' "$C_CYN" "$d" "$C_OFF"
    _git() { git --no-pager -c core.fsmonitor= -c core.hooksPath=/dev/null -c core.pager=cat -c safe.directory='*' -C "$d" "$@" 2>/dev/null; }
    echo "    recent commits:"; _git log --all --oneline -n 25 | sed 's/^/      /'
    echo "    files deleted in history:"; _git log --all --diff-filter=D --name-only --format='      commit %h %s' | sed -n '1,40p' | sed 's/^/      /'
    echo "    secret-looking lines in patches (values shown: this is evidence for a forensics answer):"
    _git log --all -p -n 300 | grep -nEi '^[+-].*(password|passwd|secret|token|api[_-]?key|BEGIN [A-Z ]*PRIVATE KEY)' | cut -c1-200 | sed -n '1,40p' | sed 's/^/      /'
  done < <(find / \( "${FIND_PRUNE[@]}" -o -path /usr -o -path /var/lib -o -path /var/cache \) -prune -o -type d -name .git -print 2>/dev/null | head -n 30)
}

forensics_history() {
  local f
  _f_h "Shell histories: commands with tokens, credentials, downloads or network tools"
  for f in /root/.bash_history /home/*/.bash_history /root/.zsh_history /home/*/.zsh_history /home/*/.mysql_history /root/.mysql_history; do
    [ -f "$f" ] || continue
    if [ -L "$f" ]; then printf '  %s is a symlink to %s\n' "$f" "$(readlink "$f")"; continue; fi
    printf '  %s[%s]%s (%s lines)\n' "$C_CYN" "$f" "$C_OFF" "$(wc -l < "$f" | tr -d ' ')"
    grep -nEi 'Authorization:|Bearer |password|passwd|token|secret|api[_-]?key|curl |wget |nc |ncat|socat|ssh |scp |base64|chmod \+s|useradd|usermod|crontab|mysql|docker' "$f" | cut -c1-240 | sed -n '1,40p' | sed 's/^/    /'
  done
}

forensics_sockets() {
  local u f
  _f_h "Systemd sockets (a socket with no packaged unit or no service to activate is suspicious)"
  systemctl list-sockets --all --no-pager 2>/dev/null | sed 's/^/  /'
  echo "  socket unit files not shipped by a package:"
  for f in /etc/systemd/system/*.socket /usr/lib/systemd/system/*.socket; do
    [ -f "$f" ] || continue
    is_owned "$f" && continue
    u=${f##*/}
    printf '    %s   listen: %s   service present: %s\n' "$f" "$(grep -E '^Listen' "$f" | tr '\n' ' ')" \
      "$([ -n "$(find /etc/systemd /usr/lib/systemd -name "${u%.socket}.service" 2>/dev/null | head -n 1)" ] && echo yes || echo NO)"
  done
  _f_h "Listening ports"
  ss -tulpn 2>/dev/null | sed 's/^/  /'
}

# forensics_ports: the Week 09 port/backdoor commands, plus a table that ties
# each listening port to its process, executable, package and unit. Unfamiliar
# ports are labelled, never judged malicious here.
forensics_ports() {
  local proto st addr proc port pid exe pkg unit known k
  _f_h "ss -ln (every listening socket, numeric, incl. unix sockets: first 80 lines)"
  ss -ln 2>/dev/null | sed -n '1,80p' | sed 's/^/  /'
  _f_h "ss -tulnp (TCP/UDP listeners with their processes)"
  ss -tulnp 2>/dev/null | sed 's/^/  /'
  _f_h "lsof -i -n -P (every process with an internet socket)"
  if have lsof; then lsof -i -n -P 2>/dev/null | sed -n '1,120p' | sed 's/^/  /'
  else echo "  lsof is not installed (ss output above covers listeners; nothing is installed)"; fi
  _f_h "Listener summary: port -> process -> package -> unit"
  printf '  %-6s %-22s %-8s %-28s %-22s %-24s %s\n' PROTO ADDRESS PID EXECUTABLE PACKAGE UNIT SERVICE-DB
  while read -r proto st _rq _sq addr _peer proc; do
    [ -n "$addr" ] || continue
    port=${addr##*:}
    pid=$(printf '%s' "$proc" | grep -oE 'pid=[0-9]+' | head -n 1 | cut -d= -f2)
    exe=""; pkg=""; unit=""
    if [ -n "$pid" ]; then
      exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
      pkg=$(pkg_of "${exe% (deleted)}"); unit=$(ps -o unit= -p "$pid" 2>/dev/null)
    fi
    known="unclassified"
    for k in $(svc_keys); do
      case ",$(svc_field "$k" 5)," in *",$port/$proto,"*) known="$k"; break ;; esac
    done
    printf '  %-6s %-22s %-8s %-28s %-22s %-24s %s\n' "$proto" "$addr" "${pid:--}" "${exe:--}" "${pkg:-NOT-PACKAGED}" "${unit:--}" "$known"
  done < <(ss -H -tulpn 2>/dev/null)
  echo "  'unclassified' only means the port is not in the toolkit's service list; check the README before acting."
}

forensics_recent() {
  local days=${1:-7}
  [[ $days =~ ^[0-9]+$ ]] || days=7
  _f_h "Non-packaged files modified in the last $days day(s)"
  find /etc /usr/local /usr/bin /usr/sbin /var/www /opt /srv /root /home -xdev \( -name .cache -o -name .mozilla \) -prune -o -type f -mtime "-$days" -print 2>/dev/null \
    | not_owned_filter | head -n 200 | while IFS= read -r f; do printf '  %s  %s\n' "$(stat -c '%y' -- "$f" | cut -c1-16)" "$f"; done | sort
}

forensics_db() {
  local d
  _f_h "Database overview (read-only)"
  if ! _db_up; then echo "  MariaDB/MySQL not reachable as root over the local socket"; return 0; fi
  for d in $(_db_q 'SHOW DATABASES'); do
    case "$d" in information_schema|performance_schema|mysql|sys) continue ;; esac
    printf '  %s[%s]%s tables: %s\n' "$C_CYN" "$d" "$C_OFF" "$(_db_q "SHOW TABLES FROM \`$d\`" | tr '\n' ' ')"
  done
  echo "  To look up a record yourself:  sudo $DBCLI -e \"SELECT * FROM <db>.<table> LIMIT 20\""
}

# forensics_decode KIND TEXT|@FILE
forensics_decode() {
  local kind=${1:-} in=${2:-} s i a low up p pad
  if [ -z "$kind" ] || [ -z "$in" ]; then
    echo "usage: cpkit forensics decode <b64|hex|rot13|caesar|url|jwt|rev|ws> <text or @file>"
    return 1
  fi
  case "$in" in @*) s=$(cat -- "${in#@}" 2>/dev/null) ;; *) s=$in ;; esac
  case "$kind" in
    b64) printf '%s' "$s" | tr -d ' \n' | base64 -d 2>/dev/null | tr -cd '[:print:]\n'; echo ;;
    hex) if have xxd; then printf '%s' "$s" | tr -d ' \n:' | xxd -r -p | tr -cd '[:print:]\n'
         else printf '%b' "$(printf '%s' "$s" | tr -d ' \n:' | sed 's/../\\x&/g')" | tr -cd '[:print:]\n'; fi; echo ;;
    rot13) printf '%s\n' "$s" | tr 'A-Za-z' 'N-ZA-Mn-za-m' ;;
    caesar)
      a=abcdefghijklmnopqrstuvwxyz
      for i in $(seq 1 25); do
        low="${a:$i}${a:0:$i}"
        up=$(printf '%s' "$low" | tr 'a-z' 'A-Z')
        printf '  shift %2d: %s\n' "$i" "$(printf '%s' "$s" | tr "a-zA-Z" "$low$up")"
      done ;;
    url) printf '%b\n' "$(printf '%s' "$s" | sed 's/+/ /g; s/%\([0-9A-Fa-f][0-9A-Fa-f]\)/\\x\1/g')" ;;
    rev) printf '%s\n' "$s" | rev ;;
    jwt)
      for i in 1 2; do
        p=$(printf '%s' "$s" | cut -d. -f"$i" | tr '_-' '/+')
        pad=$(( (4 - ${#p} % 4) % 4 ))
        while [ "$pad" -gt 0 ]; do p="$p="; pad=$((pad - 1)); done
        printf '  part %s: %s\n' "$i" "$(printf '%s' "$p" | base64 -d 2>/dev/null | tr -cd '[:print:]')"
      done
      p=$(printf '%s' "$s" | cut -d. -f2 | tr '_-' '/+')
      pad=$(( (4 - ${#p} % 4) % 4 )); while [ "$pad" -gt 0 ]; do p="$p="; pad=$((pad - 1)); done
      for a in exp iat nbf; do
        i=$(printf '%s' "$p" | base64 -d 2>/dev/null | grep -oE "\"$a\"[[:space:]]*:[[:space:]]*[0-9]+" | grep -oE '[0-9]+$')
        [ -n "$i" ] && printf '  %s = %s (%s UTC)\n' "$a" "$i" "$(date -u -d "@$i" '+%F %T' 2>/dev/null)"
      done ;;
    ws)
      # whitespace-encoded bits: each line of 7 or 8 tabs/spaces is one character (tab = 1, space = 0)
      printf '%s\n' "$s" | awk '
        /^[ \t]+$/ && (length($0) == 7 || length($0) == 8) {
          v = 0
          for (i = 1; i <= length($0); i++) v = v * 2 + (substr($0, i, 1) == "\t" ? 1 : 0)
          out = out sprintf("%c", v)
        }
        END { print "  tab=1/space=0: " out }'
      printf '%s\n' "$s" | awk '
        /^[ \t]+$/ && (length($0) == 7 || length($0) == 8) {
          v = 0
          for (i = 1; i <= length($0); i++) v = v * 2 + (substr($0, i, 1) == " " ? 1 : 0)
          out = out sprintf("%c", v)
        }
        END { print "  space=1/tab=0: " out }' ;;
    *) echo "unknown decoder: $kind"; return 1 ;;
  esac
}

forensics_main() {
  local topic=${1:-menu}
  if [ "$#" -gt 0 ]; then shift; fi
  FX_OUT="$CPKIT_STATE/runs/forensics-$RUNID.txt"
  case "$topic" in
    questions) forensics_questions ;;
    hidden) forensics_hidden ;;
    magic) forensics_magic ;;
    meta) forensics_meta "$@" ;;
    authlog) forensics_authlog ;;
    web) forensics_web ;;
    git) forensics_git ;;
    history) forensics_history ;;
    sockets) forensics_sockets ;;
    ports) forensics_ports ;;
    recent) forensics_recent "$@" ;;
    db) forensics_db ;;
    decode) forensics_decode "$@" ;;
    all)
      { forensics_questions; forensics_hidden; forensics_magic; forensics_authlog; forensics_web
        forensics_git; forensics_history; forensics_sockets; forensics_ports; forensics_recent 7; forensics_db; } 2>&1 | tee "$FX_OUT"
      ui_info "saved to $FX_OUT" ;;
    menu)
      ui_title "Forensics helpers (read-only)"
      cat <<'EOF'
   1) show forensics question files     6) git repositories and history
   2) hidden / oddly named files        7) shell histories
   3) extension vs content mismatches   8) sockets and listening ports
   4) failed and accepted logins        9) recently modified files
   5) web roots, comments, hidden pages 0) database overview
   a) run all and save a report         m) metadata of one file
   p) ports and backdoors (ss -ln, ss -tulnp, lsof -i -n -P)
   d) decode text (b64 hex rot13 caesar url jwt rev ws)
EOF
      ask_key "choice:" "1234567890ampdq" || return 0
      case "$REPLY_KEY" in
        1) forensics_questions ;; 2) forensics_hidden ;; 3) forensics_magic ;; 4) forensics_authlog ;;
        5) forensics_web ;; 6) forensics_git ;; 7) forensics_history ;; 8) forensics_sockets ;;
        9) forensics_recent 7 ;; 0) forensics_db ;; a) forensics_main all ;; p) forensics_ports ;;
        m) ask_line "file:" && forensics_meta "$REPLY_LINE" ;;
        d) ask_line "decoder (b64 hex rot13 caesar url jwt rev ws):" && topic=$REPLY_LINE && ask_line "text, or @/path/to/file:" && forensics_decode "$topic" "$REPLY_LINE" ;;
      esac ;;
    *) echo "usage: cpkit forensics [questions|hidden|magic|meta FILE|authlog|web|git|history|sockets|ports|recent [DAYS]|db|decode KIND TEXT|all]"; return 1 ;;
  esac
}
