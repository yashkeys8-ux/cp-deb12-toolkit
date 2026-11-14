# shellcheck shell=bash
# 72_web_ftp.sh - Apache, Nginx, PHP, vsftpd, Samba and BIND configuration,
# plus web-root exposure (secrets, backups, webshells). Each part is active
# only when that component is installed. Config edits go through
# fxm_validated: edit, syntax-check (apache2ctl/nginx -t/testparm), reload,
# and restore the file if either step fails.

WEBSHELL_RE='(system|exec|shell_exec|passthru|popen|proc_open|assert|eval)[[:space:]]*\([^)]*\$_(GET|POST|REQUEST|COOKIE|SERVER)|eval[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|str_rot13|gzuncompress)|preg_replace[[:space:]]*\([^)]*/e["'"'"']|\$_(GET|POST|REQUEST)\[[^]]+\][[:space:]]*\(|Runtime\.getRuntime\(\)\.exec|c99shell|r57shell|WSO[[:space:]]|b374k'

mod_web_applicable() {
  [ -d /etc/apache2 ] || [ -d /etc/nginx ] || [ -d /etc/php ] || [ -f /etc/vsftpd.conf ] || [ -f /etc/samba/smb.conf ] || [ -d /etc/bind ] || [ -d /var/www ]
}

mod_web_types() {
  deftype apache.setting    policy     2 low  none fxm_validated auto "Set the Apache directive, run configtest, reload"
  deftype apache.indexes    policy     4 med  none fxm_validated auto "Remove 'Indexes' from the Options line (directory listing), configtest, reload"
  deftype nginx.line        policy     2 med  none fxm_validated auto "Replace the Nginx directive line, run nginx -t, reload"
  deftype nginx.http_set    policy     2 low  none fxm_validated auto "Set the directive inside the http block of nginx.conf, run nginx -t, reload"
  deftype web.exposed_file  policy     2 med  none fx_quarantine auto "Move the secret/backup file out of the web root into quarantine (the app may need it relocated, not removed)"
  deftype web.webshell      malicious  4 med  none fx_quarantine auto "Quarantine the webshell (answer the forensics questions about it first)"
  deftype php.setting       policy     2 low  none fxm_validated auto "Set the php.ini value and reload php-fpm"
  deftype ftp.setting       policy     2 med  none fxm_validated auto "Set the vsftpd option and restart vsftpd"
  deftype samba.line        policy     4 med  none fxm_validated auto "Replace the smb.conf line, run testparm, reload smbd"
  deftype bind.setting      suspicious 4 med  none none          none "BIND allows open recursion or zone transfer: restrict it in named.conf.options by hand"
}

# _conf_last DIRECTIVE FILE...: "file:line:text" of the last active occurrence (case-insensitive)
_conf_last() {
  local d=$1
  shift
  grep -nHiE "^[[:space:]]*$d([[:space:]]|=)" "$@" 2>/dev/null | tail -n 1
}

_web_roots() {
  {
    [ -d /var/www ] && echo /var/www
    grep -rhE '^[[:space:]]*root[[:space:]]+/' /etc/nginx 2>/dev/null | awk '{ gsub(/;/, "", $2); print $2 }'
    grep -rhiE '^[[:space:]]*DocumentRoot[[:space:]]+' /etc/apache2/sites-enabled /etc/apache2/apache2.conf 2>/dev/null | awk '{ gsub(/"/, "", $2); print $2 }'
  } | sort -u | while IFS= read -r r; do
    case "$r" in /|/etc|/usr|/home|/root|/var|"") continue ;; esac
    [ -d "$r" ] && printf '%s\n' "$r"
  done
}

_scan_apache() {
  local files=() f hit file n body val new sec
  [ -d /etc/apache2 ] && have apache2ctl || return 0
  for f in /etc/apache2/apache2.conf /etc/apache2/conf-enabled/*.conf /etc/apache2/sites-enabled/*.conf; do
    [ -f "$f" ] && files+=("$f")
  done
  [ "${#files[@]}" -gt 0 ] || return 0
  sec=/etc/apache2/conf-enabled/security.conf
  [ -f "$sec" ] || sec=/etc/apache2/apache2.conf

  hit=$(_conf_last HostnameLookups "${files[@]}")
  if [ -n "$hit" ] && printf '%s' "${hit##*:}" | grep -Eiq 'HostnameLookups[[:space:]]+(On|Double)'; then
    emit apache.setting hostnamelookups "Apache HostnameLookups is on" "$hit" apache fx_kv "${hit%%:*}" sp HostnameLookups Off
  fi
  hit=$(_conf_last ServerTokens "${files[@]}")
  if [ -z "$hit" ] || ! printf '%s' "${hit##*:}" | grep -Eiq 'ServerTokens[[:space:]]+Prod'; then
    file=$sec; [ -n "$hit" ] && file=${hit%%:*}
    EMIT_TIER=4 emit apache.setting servertokens "Apache ServerTokens reveals version details" "${hit:-not set (default Full)}" apache fx_kv "$file" sp ServerTokens Prod
  fi
  hit=$(_conf_last ServerSignature "${files[@]}")
  if [ -n "$hit" ] && printf '%s' "${hit##*:}" | grep -Eiq 'ServerSignature[[:space:]]+(On|EMail)'; then
    EMIT_TIER=4 emit apache.setting serversignature "Apache ServerSignature is on" "$hit" apache fx_kv "${hit%%:*}" sp ServerSignature Off
  fi
  hit=$(_conf_last TraceEnable "${files[@]}")
  if [ -n "$hit" ] && printf '%s' "${hit##*:}" | grep -Eiq 'TraceEnable[[:space:]]+(On|extended)'; then
    EMIT_TIER=4 emit apache.setting traceenable "Apache TRACE method is enabled" "$hit" apache fx_kv "${hit%%:*}" sp TraceEnable Off
  fi
  for f in "${files[@]}"; do
    while IFS= read -r hit; do
      n=${hit%%:*}; body=${hit#*:}
      new=$(printf '%s\n' "$body" | sed -E 's/[[:space:]]+\+?Indexes//')
      if printf '%s' "$new" | grep -Eq '^[[:space:]]*Options[[:space:]]*$'; then new="${new%%Options*}Options None"; fi
      emit_vline apache.indexes "Apache directory listing enabled (Options Indexes) in $f" "$f" "$n" "$body" apache fx_replace_line "$new"
    done < <(grep -nE '^[[:space:]]*Options[[:space:]].*[[:space:]]\+?Indexes' "$f" 2>/dev/null)
  done
  if grep -Eq '^[[:space:]]*export[[:space:]]+APACHE_RUN_USER=root' /etc/apache2/envvars 2>/dev/null; then
    inv web "Apache is configured to run as root in /etc/apache2/envvars (change APACHE_RUN_USER to www-data by hand)"
  fi
}

_scan_nginx() {
  local files=() f hit n body ind new any=0
  [ -d /etc/nginx ] && have nginx || return 0
  for f in /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*; do
    [ -f "$f" ] && files+=("$f")
  done
  [ "${#files[@]}" -gt 0 ] || return 0
  for f in "${files[@]}"; do
    while IFS= read -r hit; do
      n=${hit%%:*}; body=${hit#*:}
      ind=${body%%[![:space:]]*}
      case "$(printf '%s' "$body" | tr -s '[:space:]' ' ' | sed 's/^ //')" in
        "user root"*)
          emit_vline nginx.line "Nginx workers run as root ($f)" "$f" "$n" "$body" nginx fx_replace_line "${ind}user www-data;" ;;
        "server_tokens on"*)
          emit_vline nginx.line "Nginx reveals its version (server_tokens on) in $f" "$f" "$n" "$body" nginx fx_replace_line "${ind}server_tokens off;" ;;
        "access_log off"*)
          emit_vline nginx.line "Nginx access logging is off in $f" "$f" "$n" "$body" nginx fx_replace_line "${ind}access_log /var/log/nginx/access.log;" ;;
        "autoindex on"*)
          EMIT_TIER=4 emit_vline nginx.line "Nginx directory listing (autoindex on) in $f" "$f" "$n" "$body" nginx fx_replace_line "${ind}autoindex off;" ;;
        "ssl_protocols "*)
          if printf '%s' "$body" | grep -Eq 'SSLv[23]|TLSv1([[:space:];]|$)|TLSv1\.1'; then
            emit_vline nginx.line "Nginx allows obsolete TLS/SSL versions in $f" "$f" "$n" "$body" nginx fx_replace_line "${ind}ssl_protocols TLSv1.2 TLSv1.3;"
          fi ;;
      esac
    done < <(grep -nE '^[[:space:]]*(user|server_tokens|access_log|autoindex|ssl_protocols)[[:space:]]' "$f" 2>/dev/null)
    grep -Eq '^[[:space:]]*server_tokens[[:space:]]' "$f" 2>/dev/null && any=1

    # alias traversal: "location /x {" (no trailing slash) whose block has "alias .../;"
    while IFS= read -r n; do
      [ -n "$n" ] || continue
      body=$(sed -n "${n}p" "$f")
      new=$(printf '%s\n' "$body" | sed -E 's#(location[[:space:]]+/[^[:space:]{]*[^/[:space:]{])([[:space:]]*\{)#\1/\2#')
      [ "$new" != "$body" ] || continue
      emit_vline nginx.line "Nginx alias without trailing slash on the location allows path traversal ($f)" "$f" "$n" "$body" nginx fx_replace_line "$new"
    done < <(awk '
      /^[ \t]*location[ \t]+\/[^ \t{]*[^\/ \t{][ \t]*\{/ { loc = NR; next }
      loc && /^[ \t]*alias[ \t]+[^;]*\/;/ { print loc; loc = 0 }
      /\}/ { loc = 0 }' "$f" 2>/dev/null)
  done
  if [ "$any" = "0" ]; then
    emit nginx.http_set server_tokens "Nginx has no active server_tokens directive (default reveals the version)" \
      "$(grep -n 'server_tokens' /etc/nginx/nginx.conf 2>/dev/null)" nginx fx_nginx_http_insert /etc/nginx/nginx.conf server_tokens off
  fi
}

_scan_webroots() {
  local r f n=0
  while IFS= read -r r; do
    inv web "web root: $r"
    while IFS= read -r f; do
      case "$f" in */.git) EMIT_TIER=4 EMIT_RISK=high emit web.exposed_file "$f" "Git repository inside the web root (history may hold secrets): $f" "$(ls -ld -- "$f")" "$f" ;;
        *) emit web.exposed_file "$f" "Secret or backup file served from the web root: $f" "$(ls -l -- "$f")
$(head -c 300 -- "$f" 2>/dev/null | tr -cd '[:print:]\n' | sed -E 's/((PASS|SECRET|TOKEN|KEY)[A-Z_]*[=:][[:space:]]*).*/\1<redacted>/I' | sed -n '1,6p')" "$f" ;;
      esac
    done < <(find "$r" \( -name '.env' -o -name '.env.*' -o -name '*.bak' -o -name '*.old' -o -name '*.orig' -o -name '*.sql' -o -name '*.swp' \
                -o -name '*~' -o -name '.htpasswd' -o -name 'id_rsa' -o -name 'id_ed25519' -o -name '*.pem' -o -name '*.key' \
                -o -name 'backup*.zip' -o -name 'backup*.tar*' -o -name '.git' \) -print -prune 2>/dev/null | head -n 100)
    while IFS= read -r f; do
      n=$((n + 1)); [ "$n" -le 50 ] || break
      emit web.webshell "$f" "Webshell pattern in $f" "$(grep -nE "$WEBSHELL_RE" "$f" 2>/dev/null | cut -c1-200 | sed -n '1,6p')" "$f"
    done < <(grep -rlE --include='*.php' --include='*.phtml' --include='*.php[0-9]' --include='*.jsp' --include='*.aspx' --include='*.cgi' \
               "$WEBSHELL_RE" "$r" 2>/dev/null)
  done < <(_web_roots)
}

_scan_php() {
  local ini k v want tier
  for ini in /etc/php/*/*/php.ini; do
    [ -f "$ini" ] || continue
    for k in allow_url_include allow_url_fopen expose_php; do
      v=$(awk -F= -v k="$k" '{ key = $1; gsub(/[ \t]/, "", key); if (key == k) { val = $2; gsub(/[ \t]/, "", val); v = val } } END { print v }' "$ini")
      case "$v" in On|on|1|ON|true|True) ;; *) continue ;; esac
      tier=2; [ "$k" = "expose_php" ] && tier=4
      EMIT_TIER=$tier emit php.setting "$ini|$k" "PHP $k is On in $ini" "$k = $v" php fx_kv "$ini" eqsp "$k" Off "" ";"
    done
  done
}

_scan_ftp() {
  local f=/etc/vsftpd.conf k v
  [ -f "$f" ] || return 0
  _vs() { awk -F= -v k="$1" '$1 == k { v = $2 } END { print v }' "$f" | tr -d ' \r'; }
  v=$(_vs anonymous_enable)
  if [ "$v" = "YES" ]; then EMIT_TIER=4 emit ftp.setting anon "vsftpd allows anonymous logins" "anonymous_enable=$v" vsftpd fx_kv "$f" eq anonymous_enable NO; fi
  for k in anon_upload_enable anon_mkdir_write_enable; do
    v=$(_vs "$k")
    if [ "$v" = "YES" ]; then EMIT_TIER=4 emit ftp.setting "$k" "vsftpd lets anonymous users write ($k)" "$k=$v" vsftpd fx_kv "$f" eq "$k" NO; fi
  done
  v=$(_vs chroot_local_user)
  if [ "$v" != "YES" ]; then
    emit ftp.setting chroot "vsftpd users are not chrooted to their home directory" \
      "chroot_local_user=${v:-unset}
note: with chroot on, vsftpd refuses logins when the home directory is writable unless allow_writeable_chroot=YES; test an FTP login after this fix" \
      vsftpd fx_kv "$f" eq chroot_local_user YES
  fi
  v=$(_vs local_umask)
  case "$v" in
    022|027|077|0022|0027|0077) ;;
    "") [ "$(_vs local_enable)" = "YES" ] && EMIT_TIER=4 emit ftp.setting umask "vsftpd local_umask is not set (default 077 applies; set explicitly)" "local_umask unset" vsftpd fx_kv "$f" eq local_umask 022 ;;
    *) emit ftp.setting umask "vsftpd upload umask is insecure (local_umask=$v)" "local_umask=$v" vsftpd fx_kv "$f" eq local_umask 022 ;;
  esac
  v=$(_vs xferlog_enable)
  if [ "$v" = "NO" ]; then EMIT_TIER=4 EMIT_RISK=low emit ftp.setting xferlog "vsftpd transfer logging is off" "xferlog_enable=$v" vsftpd fx_kv "$f" eq xferlog_enable YES; fi
  inv web "vsftpd: write_enable=$(_vs write_enable) ssl_enable=$(_vs ssl_enable) local_enable=$(_vs local_enable) (README decides these)"
}

_scan_samba_bind() {
  local f=/etc/samba/smb.conf hit n body ind ev
  if [ -f "$f" ]; then
    while IFS= read -r hit; do
      n=${hit%%:*}; body=${hit#*:}
      ind=${body%%[![:space:]]*}
      if printf '%s' "$body" | grep -Eiq 'map to guest'; then
        emit_vline samba.line "Samba maps failed logins to the guest account" "$f" "$n" "$body" samba fx_replace_line "${ind}map to guest = never"
      else
        emit_vline samba.line "Samba share allows guest access" "$f" "$n" "$body" samba fx_replace_line "${ind}guest ok = no"
      fi
    done < <(grep -niE '^[[:space:]]*((guest ok|public)[[:space:]]*=[[:space:]]*yes|map to guest[[:space:]]*=[[:space:]]*bad (user|password))' "$f" 2>/dev/null)
  fi
  if [ -d /etc/bind ]; then
    ev=$(grep -rnHE 'allow-(transfer|recursion|query-cache)[[:space:]]*\{[[:space:]]*any' /etc/bind 2>/dev/null)
    if [ -n "$ev" ]; then emit bind.setting open "BIND allows zone transfer or recursion to anyone" "$ev"; fi
  fi
}

mod_web_detect() {
  _scan_apache
  _scan_nginx
  _scan_webroots
  _scan_php
  _scan_ftp
  _scan_samba_bind
}

# fx_nginx_http_insert FILE DIRECTIVE VALUE: uncomment an existing commented
# directive, or insert it right after the "http {" line. Used via fxm_validated.
fx_nginx_http_insert() {
  local file=$1 dir=$2 val=$3 tmp
  fx_begin || return $?
  _fx_resolve "$file" || return 1
  [ -f "$FXP" ] || return 3
  [[ $dir =~ ^[a-z_]+$ ]] || return 1
  grep -Eq '^[[:space:]]*http[[:space:]]*\{' "$FXP" || { ui_err "no 'http {' line in $FXP"; return 1; }
  tmp=$(mk_tmp) || return 1
  if grep -Eq "^[[:space:]]*#[[:space:]]*$dir[[:space:]]" "$FXP"; then
    NG_VAL="$val" awk -v d="$dir" '
      BEGIN { v = ENVIRON["NG_VAL"]; done = 0 }
      { t = $0; sub(/^[ \t]*#[ \t]*/, "", t)
        if (!done && $0 ~ /^[ \t]*#/ && index(t, d " ") == 1) { print "\t" d " " v ";"; done = 1; next }
        print }' "$FXP" > "$tmp"
  else
    NG_VAL="$val" awk -v d="$dir" '
      BEGIN { v = ENVIRON["NG_VAL"]; done = 0 }
      { print
        if (!done && $0 ~ /^[ \t]*http[ \t]*\{/) { print "\t" d " " v ";"; done = 1 } }' "$FXP" > "$tmp"
  fi
  _fx_commit_file "$tmp" "$FXP" "set $dir $val in the http block of $FXP"
}
