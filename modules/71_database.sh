# shellcheck shell=bash
# 71_database.sh - MariaDB/MySQL, Redis and PostgreSQL checks. Active only when
# one of them is present. Audit issues SELECT/SHOW statements only. Dropping a
# database account is never automatic: application accounts look exactly like
# attacker accounts, so each one needs your approval, and its grants are saved
# first so it can be recreated by hand.

DBCLI=""
DB_NAME_RE='^[A-Za-z0-9_.%:-]*$'

mod_database_applicable() {
  have mariadb || have mysql || [ -d /etc/mysql ] || [ -f /etc/redis/redis.conf ] || [ -d /etc/postgresql ]
}

mod_database_types() {
  deftype db.bind_address     policy     2 med  services fxm_validated        auto   "Bind the database to 127.0.0.1 and restart it (reverted if it fails to start)"
  deftype db.cnf_setting      suspicious 4 med  none     fxm_validated        auto   "Correct the dangerous server option and restart the database (reverted on failure)"
  deftype db.anonymous_user   policy     2 low  none     fxm_db_drop_user     manual "Drop the anonymous database account (grants saved first)"
  deftype db.remote_root      policy     2 med  none     fxm_db_drop_user     manual "Drop the root account that can log in remotely (grants saved first)"
  deftype db.root_no_password policy     2 med  none     fxm_db_root_password manual "Set a database root password you type in (socket login for system root is kept)"
  deftype db.risky_user       suspicious 2 high users    fxm_db_drop_user     manual "Drop this database account (grants saved first; make sure no application uses it)"
  deftype db.test_database    policy     4 low  none     fxm_db_drop_test     manual "Drop the 'test' database and its open grants (dumped first if possible)"
  deftype cred.my_cnf         policy     4 low  none     fx_chmod             auto   "Make the client credential file readable by its owner only"
  deftype redis.setting       policy     2 med  services fxm_validated        auto   "Set the Redis option and restart Redis (reverted if it fails to start)"
  deftype pg.trust            suspicious 4 med  none     none                 none   "PostgreSQL accepts network logins without a password (trust): edit pg_hba.conf by hand"
}

_db_cli() {
  DBCLI=""
  if have mariadb; then DBCLI=mariadb; elif have mysql; then DBCLI=mysql; fi
  [ -n "$DBCLI" ]
}
_db_q() { timeout 15 "$DBCLI" -N -B -e "$1" 2>/dev/null; }
_db_up() { _db_cli && _db_q 'SELECT 1' >/dev/null; }

mod_database_detect() {
  local ev f n line body key val user host plugin auth grants h mode last cfgf

  # ---- MariaDB / MySQL configuration files ----
  if [ -d /etc/mysql ]; then
    last=$(grep -rnHE '^[[:space:]]*bind[-_]address[[:space:]]*=' /etc/mysql 2>/dev/null | tail -n 1)
    if [ -n "$last" ]; then
      cfgf=${last%%:*}; body=${last#*:}; body=${body#*:}
      key=$(printf '%s' "$body" | sed -E 's/^[[:space:]]*([a-z_-]+).*/\1/')
      val=$(printf '%s' "$body" | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]+$//')
      case "$val" in
        127.0.0.1|localhost|::1) ;;
        *) emit db.bind_address bind "Database listens on '$val' instead of localhost" "$last" mariadb fx_kv "$cfgf" eqsp "$key" 127.0.0.1 "[mysqld]" ;;
      esac
    elif [ -f /etc/mysql/mariadb.conf.d/50-server.cnf ]; then
      emit db.bind_address bind "Database has no bind-address set (listens on every interface)" "no active bind-address line under /etc/mysql" \
        mariadb fx_kv /etc/mysql/mariadb.conf.d/50-server.cnf eqsp bind-address 127.0.0.1 "[mysqld]"
    fi
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      f=${line%%:*}; body=${line#*:}; n=${body%%:*}; body=${body#*:}
      EMIT_CLASS=malicious emit_vline db.cnf_setting "skip-grant-tables disables ALL database authentication ($f)" "$f" "$n" "$body" \
        mariadb fx_comment_line
    done < <(grep -rnHE '^[[:space:]]*skip[-_]grant[-_]tables' /etc/mysql 2>/dev/null)
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      f=${line%%:*}; body=${line#*:}; n=${body%%:*}; body=${body#*:}
      key=$(printf '%s' "$body" | sed -E 's/^[[:space:]]*([a-z_-]+).*/\1/')
      emit db.cnf_setting "$f|$n|infile" "local-infile is enabled (clients can read server files) in $f" "$f:$n: $body" \
        mariadb fx_kv "$f" eqsp "$key" 0 "[mysqld]"
    done < <(grep -rnHE '^[[:space:]]*local[-_]infile[[:space:]]*=[[:space:]]*(1|ON|on)' /etc/mysql 2>/dev/null)
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      f=${line%%:*}; body=${line#*:}; n=${body%%:*}; body=${body#*:}
      emit db.cnf_setting "$f|$n|user" "Database server is configured to run as root in $f" "$f:$n: $body" mariadb fx_kv "$f" eqsp user mysql "[mysqld]"
    done < <(grep -rnHE '^[[:space:]]*user[[:space:]]*=[[:space:]]*root' /etc/mysql 2>/dev/null)
  fi

  # ---- live accounts (read-only queries) ----
  if _db_up; then
    while IFS=$'\t' read -r user host plugin auth; do
      [ -n "$host" ] || continue
      if ! [[ $user =~ $DB_NAME_RE ]] || ! [[ $host =~ $DB_NAME_RE ]]; then
        inv database "account with unusual characters (handle by hand): '$user'@'$host'"
        continue
      fi
      if [ -z "$user" ] || [ "$user" = "NULL" ]; then
        emit db.anonymous_user "@$host" "Anonymous database account ''@'$host'" "user='' host=$host" "" "$host"
        continue
      fi
      case "$user" in mysql|mariadb.sys|mysql.sys|mysql.session|mysql.infoschema|debian-sys-maint) continue ;; esac
      if [ "$user" = "root" ]; then
        case "$host" in
          localhost|127.0.0.1|::1)
            if [ "$host" = "localhost" ] && { [ -z "$auth" ] || [ "$auth" = "NULL" ]; } && [ "$plugin" != "unix_socket" ] && [ "$plugin" != "auth_socket" ]; then
              emit db.root_no_password root "Database root@localhost has no password (plugin: ${plugin:-none})" "user=root host=localhost plugin=$plugin authentication_string=empty"
            fi ;;
          *) emit db.remote_root "root@$host" "Database root can log in from '$host'" "user=root host=$host plugin=$plugin" root "$host" ;;
        esac
        continue
      fi
      grants=$(_db_q "SHOW GRANTS FOR '$user'@'$host'")
      h=""
      if printf '%s' "$grants" | grep -Eq 'ALL PRIVILEGES ON \*\.\*|SUPER|[ ,]FILE[ ,]|WITH GRANT OPTION'; then h="has server-wide or administrative privileges"; fi
      if gate_ok users && getent passwd "$user" >/dev/null 2>&1 && ! is_authorized "$user"; then h="${h:+$h; }matches an operating-system account that is not README-authorized"; fi
      if [ -z "$auth" ] || [ "$auth" = "NULL" ]; then
        case "$plugin" in unix_socket|auth_socket) ;; *) h="${h:+$h; }has no password" ;; esac
      fi
      case "$host" in localhost|127.0.0.1|::1) ;; *) [ -n "$h" ] && h="$h; reachable from '$host'" ;; esac
      if [ -n "$h" ]; then
        emit db.risky_user "$user@$host" "Database account '$user'@'$host' $h" "$(printf '%s' "$grants" | sed -E "s/IDENTIFIED BY PASSWORD '[^']*'/IDENTIFIED BY PASSWORD '<hash>'/" | sed -n '1,8p')" "$user" "$host"
      else
        inv database "database account: '$user'@'$host' ($(printf '%s' "$grants" | head -n 1 | cut -c1-120))"
      fi
    done < <(_db_q "SELECT User, Host, plugin, authentication_string FROM mysql.user")
    if [ -n "$(_db_q "SHOW DATABASES LIKE 'test'")" ]; then
      emit db.test_database test "The default 'test' database exists" "SHOW DATABASES LIKE 'test' returned a row"
    fi
    inv database "databases: $(_db_q 'SHOW DATABASES' | tr '\n' ' ')"
  elif [ -d /etc/mysql ]; then
    inv database "database server not reachable as root over the local socket: account checks skipped (start it, or check by hand)"
  fi

  while IFS=: read -r _n _p _u _g _c h _s; do
    f="$h/.my.cnf"
    [ -f "$f" ] || continue
    mode=$(stat -c '%a' -- "$f")
    if grep -Eq '^[[:space:]]*password' "$f"; then
      case "$mode" in
        600|400) inv database "client credential file with a stored password: $f (mode $mode)" ;;
        *) emit cred.my_cnf "$f" "Database password in $f is readable by others (mode $mode)" "$(ls -l -- "$f")" "$f" 600 ;;
      esac
    fi
  done < /etc/passwd

  # ---- Redis ----
  f=/etc/redis/redis.conf
  if [ -f "$f" ]; then
    if grep -Eq '^[[:space:]]*protected-mode[[:space:]]+no' "$f"; then
      emit redis.setting protected "Redis protected-mode is off" "$(grep -nE '^[[:space:]]*protected-mode' "$f")" redis fx_kv "$f" sp protected-mode yes
    fi
    ev=$(grep -nE '^[[:space:]]*bind[[:space:]]' "$f" | tail -n 1)
    if [ -z "$ev" ] || printf '%s' "$ev" | grep -Eq '0\.0\.0\.0|[[:space:]]\*|[[:space:]]::([[:space:]]|$)'; then
      emit redis.setting bind "Redis listens on every interface" "${ev:-no bind line}" redis fx_kv "$f" sp bind "127.0.0.1 -::1"
    fi
    if ! grep -Eq '^[[:space:]]*requirepass[[:space:]]+[^[:space:]]' "$f"; then
      inv database "Redis has no requirepass set (acceptable only when bound to localhost)"
    fi
  fi

  # ---- PostgreSQL ----
  for f in /etc/postgresql/*/*/pg_hba.conf; do
    [ -f "$f" ] || continue
    ev=$(grep -nE '^[[:space:]]*host(ssl|nossl)?[[:space:]].*[[:space:]]trust([[:space:]]|$)' "$f")
    if [ -n "$ev" ]; then emit pg.trust "$f" "PostgreSQL trust authentication for network connections in $f" "$ev"; fi
  done
}

# ------------------------------ fixers ---------------------------------------

_db_save() {   # USER HOST -> DBS (file with the account's definition and grants)
  [ -n "$BK_DIR" ] || bk_init || return 1
  BK_SEQ=$((BK_SEQ + 1))
  DBS="$BK_DIR/db.$BK_SEQ.sql"
  {
    echo "-- cpkit: saved before dropping '$1'@'$2' on $(date)"
    _db_q "SHOW CREATE USER '$1'@'$2'" | sed 's/$/;/'
    _db_q "SHOW GRANTS FOR '$1'@'$2'" | sed 's/$/;/'
  } > "$DBS"
  [ -s "$DBS" ]
}

fxm_db_drop_user() {
  local user=$1 host=$2
  fx_begin || return $?
  _db_up || { ui_err "database not reachable as root"; return 1; }
  [[ $user =~ $DB_NAME_RE ]] && [[ $host =~ $DB_NAME_RE ]] || { ui_err "unusual characters in the account name; do this by hand"; return 1; }
  if [ "$user" = "root" ]; then
    case "$host" in localhost|127.0.0.1|::1) ui_err "refusing to drop local root"; return 1 ;; esac
  fi
  [ -n "$(_db_q "SELECT 1 FROM mysql.user WHERE User='$user' AND Host='$host'")" ] || return 3
  _db_save "$user" "$host" || ui_warn "could not save the account definition first"
  ask_yn "  Drop database account '$user'@'$host'? (definition saved in ${DBS:-nowhere})" n || return 1
  if ! printf "DROP USER '%s'@'%s';\nFLUSH PRIVILEGES;\n" "$user" "$host" | "$DBCLI"; then ui_err "DROP USER failed"; return 1; fi
  jr_add "dropped database account '$user'@'$host'" manual "to recreate: $DBCLI < ${DBS:-<no saved file>}"
}

fxm_db_root_password() {
  local p1 p2
  fx_begin || return $?
  _db_up || { ui_err "database not reachable as root"; return 1; }
  ask_secret "  New database root password:" || return 1; p1=$REPLY_SECRET
  ask_secret "  Again:" || return 1; p2=$REPLY_SECRET
  REPLY_SECRET=""
  if [ -z "$p1" ] || [ "$p1" != "$p2" ]; then ui_err "empty or different; not changed"; return 1; fi
  case "$p1" in *"'"*|*'\'*) ui_err "the password may not contain a quote or backslash"; return 1 ;; esac
  # unix_socket stays as an alternative so 'sudo mariadb' and Debian maintenance scripts keep working
  if ! printf "ALTER USER 'root'@'localhost' IDENTIFIED VIA unix_socket OR mysql_native_password USING PASSWORD('%s');\nFLUSH PRIVILEGES;\n" "$p1" | "$DBCLI"; then
    p1=""; p2=""
    ui_err "ALTER USER failed (on MySQL rather than MariaDB this syntax differs; set the password by hand)"; return 1
  fi
  p1=""; p2=""
  logf RUN "database root password changed (value not logged)"
  jr_add "database root password set" manual "not reversible; reset with: ALTER USER 'root'@'localhost' IDENTIFIED VIA unix_socket"
}

fxm_db_drop_test() {
  local dump=""
  fx_begin || return $?
  _db_up || { ui_err "database not reachable as root"; return 1; }
  [ -n "$(_db_q "SHOW DATABASES LIKE 'test'")" ] || return 3
  [ -n "$BK_DIR" ] || bk_init || return 1
  if have mariadb-dump; then dump=mariadb-dump; elif have mysqldump; then dump=mysqldump; fi
  if [ -n "$dump" ]; then "$dump" test > "$BK_DIR/db.test.sql" 2>/dev/null; fi
  if ! printf "DROP DATABASE IF EXISTS test;\nDELETE FROM mysql.db WHERE Db='test' OR Db='test\\\\_%%';\nFLUSH PRIVILEGES;\n" | "$DBCLI"; then
    ui_err "could not drop the test database"; return 1
  fi
  jr_add "dropped database 'test'" manual "dump (if any): $BK_DIR/db.test.sql"
}
