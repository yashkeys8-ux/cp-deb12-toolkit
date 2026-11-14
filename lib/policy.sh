# shellcheck shell=bash
# policy.sh - service database, required-service mapping, protected packages,
# and the policy values fixes aim for. No account names live here.

# Target values
PW_MAX_DAYS=90
PW_MIN_DAYS=7
PW_WARN_DAYS=14
PW_MINLEN=12
PW_REMEMBER=5
# Lockout reference values from the Week 09 training material (deny 3 in 15 min,
# locked 10 min). Overridable with FAILLOCK_DENY/FAILLOCK_INTERVAL/FAILLOCK_UNLOCK
# in cpkit.conf. Root is never locked (even_deny_root is not set).
FAILLOCK_DENY_DEF=3
FAILLOCK_INTERVAL_DEF=900
FAILLOCK_UNLOCK_DEF=600
FAILLOCK_DENY=$FAILLOCK_DENY_DEF
FAILLOCK_INTERVAL=$FAILLOCK_INTERVAL_DEF
FAILLOCK_UNLOCK=$FAILLOCK_UNLOCK_DEF
PAM_DEADMAN_SECS=600

# key|aliases|units|packages|ports|category
#   category: server (legitimate if the README requires it), default (ships on a
#   Debian desktop), insecure (legacy/cleartext or attack tooling)
SERVICE_DB='ssh|ssh,sshd,openssh,openssh server,openssh-server,secure shell,ssh server|ssh.service,ssh.socket|openssh-server|22/tcp|server
apache|apache,apache2,httpd,apache web server,apache2 web server|apache2.service|apache2,apache2-bin,apache2-data,apache2-utils|80/tcp,443/tcp|server
nginx|nginx,nginx web server|nginx.service|nginx,nginx-common,nginx-core,nginx-full,nginx-light,nginx-extras|80/tcp,443/tcp|server
vsftpd|vsftpd,vsftp|vsftpd.service|vsftpd|21/tcp|server
proftpd|proftpd,proftp|proftpd.service|proftpd-basic,proftpd-core|21/tcp|server
pureftpd|pure-ftpd,pureftpd|pure-ftpd.service|pure-ftpd|21/tcp|server
mariadb|mariadb,mysql,mysqld,mariadb server,mysql server|mariadb.service,mysql.service|mariadb-server,default-mysql-server,mysql-server|3306/tcp|server
postgresql|postgresql,postgres,psql|postgresql.service|postgresql|5432/tcp|server
samba|samba,smb,smbd,cifs|smbd.service,nmbd.service|samba|445/tcp,139/tcp|server
bind|bind,bind9,named|named.service,bind9.service|bind9|53/tcp,53/udp|server
docker|docker,docker engine,containerd|docker.service,docker.socket,containerd.service|docker.io,docker-ce,containerd,containerd.io|-|server
redis|redis,redis-server|redis-server.service|redis-server,redis|6379/tcp|server
postfix|postfix|postfix.service|postfix|25/tcp|server
dovecot|dovecot,imap,pop3|dovecot.service|dovecot-core,dovecot-imapd,dovecot-pop3d|143/tcp,993/tcp,110/tcp,995/tcp|server
squid|squid,squid proxy|squid.service|squid|3128/tcp|server
nfs|nfs,nfs server,nfs-kernel-server|nfs-server.service,nfs-kernel-server.service|nfs-kernel-server|2049/tcp|server
vnc|vnc,x11vnc,tigervnc,tightvnc|x11vnc.service,vncserver.service|x11vnc,tightvncserver,tigervnc-standalone-server|5900/tcp|server
xrdp|xrdp,rdp|xrdp.service,xrdp-sesman.service|xrdp|3389/tcp|server
minidlna|minidlna,dlna|minidlna.service|minidlna|8200/tcp|server
exim|exim,exim4|exim4.service|exim4,exim4-daemon-light,exim4-base|25/tcp|default
cups|cups,printing,print server|cups.service,cups.socket,cups.path,cups-browsed.service|cups,cups-daemon,cups-browsed|631/tcp|default
avahi|avahi,avahi-daemon,mdns,zeroconf|avahi-daemon.service,avahi-daemon.socket|avahi-daemon|5353/udp|default
telnet|telnet,telnetd,telnet server|inetutils-telnetd.service,telnet.socket|telnetd,inetutils-telnetd,telnetd-ssl|23/tcp|insecure
rsh|rsh,rlogin,rexec|rsh.socket,rlogin.socket,rexec.socket|rsh-server,rsh-redone-server|514/tcp,513/tcp|insecure
xinetd|xinetd|xinetd.service|xinetd|-|insecure
inetd|inetd,openbsd-inetd|inetd.service,openbsd-inetd.service|openbsd-inetd,inetutils-inetd|-|insecure
tftp|tftp,tftpd|tftpd-hpa.service,atftpd.service|tftpd-hpa,atftpd|69/udp|insecure
snmp|snmp,snmpd|snmpd.service|snmpd|161/udp|insecure
nis|nis,ypbind|ypbind.service,nis.service|nis|-|insecure
rpcbind|rpcbind,portmap|rpcbind.service,rpcbind.socket|rpcbind|111/tcp|insecure
tor|tor|tor.service|tor|9050/tcp|insecure'

# Generic README words that could mean more than one product.
SERVICE_GENERIC='ftp|vsftpd,proftpd,pureftpd
ftp server|vsftpd,proftpd,pureftpd
database|mariadb,postgresql
sql|mariadb,postgresql
web server|apache,nginx
http|apache,nginx
https|apache,nginx
www|apache,nginx
mail|postfix,exim,dovecot
mail server|postfix,exim,dovecot
smtp|postfix,exim
dns|bind
dns server|bind
file sharing|samba,nfs
remote desktop|xrdp,vnc
proxy|squid'

svc_line() { printf '%s\n' "$SERVICE_DB" | awk -F'|' -v k="$1" '$1 == k { print; exit }'; }
svc_known() { [ -n "$(svc_line "$1")" ]; }
# svc_field KEY N (2 aliases, 3 units, 4 packages, 5 ports, 6 category)
svc_field() { svc_line "$1" | cut -d'|' -f"$2"; }
svc_keys() { printf '%s\n' "$SERVICE_DB" | cut -d'|' -f1; }

svc_installed() {
  local p
  for p in $(svc_field "$1" 4 | tr ',' ' '); do
    [ "$p" = "-" ] && continue
    if pkg_installed "$p"; then return 0; fi
  done
  return 1
}

# svc_lookup TEXT -> prints a service key, or nothing if unknown/ambiguous
svc_lookup() {
  local t k cands c hit="" n=0
  t=$(printf '%s' "$1" | tr 'A-Z' 'a-z' | sed -E 's/^[^a-z0-9]+//; s/[^a-z0-9)]+$//; s/[[:space:]]+/ /g; s/ *\(.*\)$//')
  [ -n "$t" ] || return 1
  k=$(printf '%s\n' "$SERVICE_DB" | awk -F'|' -v t="$t" '
        { n = split($2, a, ","); for (i = 1; i <= n; i++) if (a[i] == t) { print $1; exit } }')
  if [ -n "$k" ]; then printf '%s\n' "$k"; return 0; fi
  cands=$(printf '%s\n' "$SERVICE_GENERIC" | awk -F'|' -v t="$t" '$1 == t { print $2; exit }')
  [ -n "$cands" ] || return 1
  for c in $(printf '%s' "$cands" | tr ',' ' '); do
    if svc_installed "$c"; then hit=$c; n=$((n + 1)); fi
  done
  if [ "$n" -eq 1 ]; then printf '%s\n' "$hit"; return 0; fi
  return 1
}

svc_required() { in_list "$1" "${CFG_REQUIRED[@]}"; }

# unit_required UNIT: is this unit part of a README-required service?
unit_required() {
  local u=$1 k x c
  case "$u" in *.*) ;; *) u="$u.service" ;; esac
  for k in "${CFG_REQUIRED[@]}"; do
    case "$k" in
      custom:*)
        c=${k#custom:}; c=${c%%:*}
        case "$c" in *.*) ;; *) c="$c.service" ;; esac
        if [ "$c" = "$u" ]; then return 0; fi
        ;;
      *)
        for x in $(svc_field "$k" 3 | tr ',' ' '); do
          if [ "$x" = "$u" ]; then return 0; fi
        done
        ;;
    esac
  done
  return 1
}

pkg_required() {
  local p=$1 k x
  for k in "${CFG_REQUIRED[@]}"; do
    case "$k" in custom:*) continue ;; esac
    for x in $(svc_field "$k" 4 | tr ',' ' '); do
      if [ "$x" = "$p" ]; then return 0; fi
    done
  done
  return 1
}

# required_ports: one "port/proto" per line for every required service
required_ports() {
  local k x c
  for k in "${CFG_REQUIRED[@]}"; do
    case "$k" in
      custom:*)
        c=${k#custom:}
        case "$c" in *:*) printf '%s\n' "${c#*:}" ;; esac
        ;;
      *)
        for x in $(svc_field "$k" 5 | tr ',' ' '); do
          [ "$x" = "-" ] || printf '%s\n' "$x"
        done
        ;;
    esac
  done
}

PROTECT_PKG_RE='^(base-files|base-passwd|bash|dash|coreutils|libc6|libc-bin|dpkg|apt|apt-utils|systemd|systemd-sysv|udev|init|sudo|login|passwd|util-linux|mount|libpam.*|grub.*|linux-image.*|initramfs-tools.*|network-manager|ifupdown|isc-dhcp-client|dbus|polkitd|lightdm|gdm3|sddm|xserver-xorg.*|mate-.*|gnome-shell|gnome-session.*|xfce4.*|cinnamon.*|plasma-.*|openssh-client|ca-certificates|python3|python3-minimal|perl-base|ufw|open-vm-tools.*|firefox-esr|chromium|chromium-common)$'

# pkg_protected PKG: must never be purged (directly or as a side effect)
pkg_protected() {
  local p=$1 meta
  if [[ $p =~ $PROTECT_PKG_RE ]]; then return 0; fi
  if [[ $p =~ $SCORING_NAME_RE ]]; then return 0; fi
  if pkg_required "$p"; then return 0; fi
  if in_list "$p" "${CFG_ALLOWED_PKGS[@]}"; then return 0; fi
  meta=$(dpkg-query -W -f='${Essential} ${Priority}' "$p" 2>/dev/null)
  case "$meta" in yes*|*" required") return 0 ;; esac
  return 1
}
