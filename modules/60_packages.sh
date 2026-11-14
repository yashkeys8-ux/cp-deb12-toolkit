# shellcheck shell=bash
# 60_packages.sh - APT sources and trust, holds, automatic updates, prohibited
# and ambiguous software, modified package files, pending updates, and
# non-packaged media / tool files.
#
# Not every security or networking tool is prohibited. Tools are split into
# "attack tooling" and "ambiguous" (wireshark, tcpdump, netcat-openbsd ...);
# ambiguous ones are flagged at lower priority with a "check the README" note,
# and anything listed as ALLOWED_PACKAGE in the configuration is left alone.

PKG_ATTACK='john john-data hydra hydra-gtk medusa ncrack patator hashcat ophcrack ophcrack-cli fcrackzip pdfcrack
rarcrack crunch sucrack lcrack cewl aircrack-ng reaver pixiewps cowpatty wifite fern-wifi-cracker kismet
ettercap-common ettercap-graphical ettercap-text-only dsniff bettercap responder yersinia hping3 masscan zmap nikto
sqlmap wfuzz dirb gobuster dirbuster wpscan metasploit-framework armitage beef-xss weevely exploitdb recon-ng
theharvester dnsenum dnsrecon fierce nbtscan enum4linux smbmap netdiscover p0f macchanger proxychains proxychains4
chntpw nmap zenmap ncat ndiff netcat-traditional cryptcat pnscan unicornscan thc-ipv6 backdoor-factory
medusa-gui sipcrack sipvicious sslstrip driftnet arp-scan arpwatch-ng knockd'
PKG_AMBIGUOUS='wireshark wireshark-qt wireshark-gtk wireshark-common tshark tcpdump netcat-openbsd socat telnet
inetutils-telnet ftp tnftp rsh-client rsh-redone-client steghide stegosuite outguess traceroute whois'
PKG_P2P='transmission transmission-gtk transmission-qt transmission-daemon transmission-cli deluge deluge-gtk deluged
qbittorrent qbittorrent-nox ktorrent rtorrent amule frostwire vuze nicotine mldonkey-server gtk-gnutella aria2'
PKG_GAMES='aisleriot gnome-mines gnome-sudoku gnome-chess quadrapassel iagno four-in-a-row five-or-more gnome-nibbles
gnome-robots gnome-tetravex lightsoff swell-foop tali hitori gnome-klotski gnome-taquin gnome-mahjongg bsdgames
bsdgames-nonfree freeciv-client-gtk3 freeciv-server minetest supertux supertuxkart openarena wesnoth pingus
nethack-console nethack-common kpat kmines ksudoku 0ad extremetuxracer hedgewars xonotic frozen-bubble'
APT_VENDOR_RE='^(download\.docker\.com|packages\.microsoft\.com|dl\.google\.com|repo\.mysql\.com|apt\.postgresql\.org|deb\.nodesource\.com|brave-browser-apt-release\.s3\.brave\.com|packages\.grafana\.com|download\.sublimetext\.com|mirror\.mariadb\.org|deb\.mariadb\.org|dlm\.mariadb\.com|packages\.redis\.io|nginx\.org|packages\.sury\.org)$'
MEDIA_RE='.*\.(mp3|mp4|m4a|m4v|wav|ogg|oga|opus|flac|aac|wma|wmv|avi|mkv|mov|flv|webm|mpg|mpeg|3gp|aiff)$'
TOOLFILE_RE='.*/(john|hydra|nmap|ncat|socat|hashcat|aircrack-ng|ophcrack|msfconsole|msfvenom|sqlmap|nikto|medusa|ettercap|crunch|hping3|masscan|responder|mimikatz[^/]*|linpeas[^/]*|pspy[^/]*|chisel|sliver-(server|client)[^/]*|[^/]*keylog[^/]*|[^/]*backdoor[^/]*|[^/]*rootkit[^/]*|[^/]*rev(erse)?[_-]?shell[^/]*)(\.[a-z0-9]+)?$'

mod_packages_applicable() { have dpkg-query && have apt-get; }

mod_packages_types() {
  deftype apt.source_untrusted   suspicious 4 med  services fx_comment_line       auto    "Comment out this APT source line"
  deftype apt.source_file        suspicious 4 med  services fx_quarantine         auto    "Quarantine the deb822 source file or stray APT file"
  deftype apt.official_missing   policy     3 low  services fxm_apt_add_official  auto    "Add the missing official Debian 12 sources in a new file"
  deftype apt.conf_insecure      suspicious 4 low  none     fx_comment_line       auto    "Comment out the APT option that disables verification or forces a proxy"
  deftype apt.pin                suspicious 4 med  none     fx_quarantine         auto    "Quarantine the APT pin file that forces or blocks versions"
  deftype apt.key                suspicious 4 med  none     fx_quarantine         auto    "Quarantine the non-packaged APT trust key"
  deftype apt.held               policy     3 low  none     fxm_apt_unhold        auto    "Release the package hold so it can be updated"
  deftype apt.auto_updates       policy     2 low  none     fxm_auto_updates      partial "Install unattended-upgrades and enable daily package-list update and unattended upgrade"
  deftype pkg.prohibited         policy     2 med  services fx_pkg_purge          manual  "Purge the package (simulated first; refuses if protected packages would go too)"
  deftype pkg.modified_file      suspicious 2 med  none     fxm_pkg_reinstall     partial "Reinstall the package to restore the modified file"
  deftype pkg.not_from_repo      suspicious 4 med  none     none                  none    "Installed package is not available from any configured repository: check its origin by hand"
  deftype pkg.updates_pending    policy     2 med  none     fxm_upgrade_all       manual  "Run apt-get update and apt-get upgrade (keeps existing config files)"
  deftype pkg.service_update     policy     2 low  none     fxm_pkg_upgrade       manual  "Upgrade this one package"
  deftype files.media            policy     3 med  none     fx_quarantine         auto    "Quarantine the non-packaged media file (do forensics first)"
  deftype files.tool             suspicious 4 med  none     fx_quarantine         auto    "Quarantine the non-packaged attack-tool file"
}

declare -gA PKG_INST=()
_pkgs_load() {
  local st p
  PKG_INST=()
  while IFS=$'\t' read -r st p; do
    case "$st" in ii*) PKG_INST[${p%%:*}]=1 ;; esac
  done < <(dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\n' 2>/dev/null)
}

_apt_host() { printf '%s' "$1" | sed -E 's#^[a-z0-9+]+://([^/@]*@)?([^/:]+).*#\2#'; }

# _apt_judge URI SUITE OPTS -> AJ: ok | vendor | bad:<reason>
_apt_judge() {
  local uri=$1 suite=$2 opts=$3 host
  AJ=ok
  case "$uri" in
    cdrom:*) AJ="vendor"; return ;;
    file:*|copy:*) AJ="bad:local file repository"; return ;;
  esac
  host=$(_apt_host "$uri")
  if printf '%s' "$opts" | grep -Eiq 'trusted=yes|allow-insecure=yes|allow-weak=yes|allow-downgrade-to-insecure=yes'; then AJ="bad:signature checking disabled"; return; fi
  case "$host" in
    snapshot.debian.org) AJ="bad:pinned to a dated snapshot (no current updates)"; return ;;
    *.debian.org|debian.org) ;;
    *) if [[ $host =~ $APT_VENDOR_RE ]]; then AJ=vendor; return; fi
       AJ="bad:unknown repository host '$host'"; return ;;
  esac
  case "$suite" in
    bookworm|bookworm-*|stable|stable-*|bookworm/*) ;;
    *) AJ="bad:suite '$suite' is not Debian 12 (bookworm)" ;;
  esac
}

_scan_apt() {
  local f n line body rest opts uri suite have_main=0 have_sec=0 have_upd=0 miss ev v uris suites trusted bad
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
    [ -f "$f" ] || continue
    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      rest=$(printf '%s' "$body" | sed -E 's/^[[:space:]]*deb(-src)?[[:space:]]+//')
      [ "$rest" != "$body" ] || continue
      opts=""
      case "$rest" in "["*) opts=${rest%%]*}; rest=$(printf '%s' "${rest#*]}" | sed -E 's/^[[:space:]]+//') ;; esac
      read -r uri suite _c <<< "$rest"
      _apt_judge "$uri" "$suite" "$opts"
      case "$AJ" in
        ok)
          case "$suite" in
            bookworm|stable) have_main=1 ;;
            bookworm-security*|stable-security*) have_sec=1 ;;
            bookworm-updates|stable-updates) have_upd=1 ;;
          esac ;;
        vendor) inv packages "third-party/vendor APT source (review against the README): $f:$n: $body" ;;
        bad:*) emit_line apt.source_untrusted "APT source: ${AJ#bad:}" "$f" "$n" "$body" ;;
      esac
    done < <(active_lines "$f")
  done
  for f in /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    uris=$(grep -iE '^URIs:' "$f" | cut -d: -f2- | tr '\n' ' ')
    suites=$(grep -iE '^Suites:' "$f" | cut -d: -f2- | tr '\n' ' ')
    trusted=$(grep -iE '^(Trusted|Allow-Insecure):[[:space:]]*yes' "$f")
    bad=""
    for uri in $uris; do
      for suite in $suites; do
        _apt_judge "$uri" "$suite" "${trusted:+trusted=yes}"
        case "$AJ" in
          ok) case "$suite" in bookworm|stable) have_main=1 ;; *-security*) have_sec=1 ;; *-updates) have_upd=1 ;; esac ;;
          bad:*) bad=${AJ#bad:} ;;
        esac
      done
    done
    if [ -n "$bad" ] && ! grep -qiE '^Enabled:[[:space:]]*no' "$f"; then
      emit apt.source_file "$f" "APT source file $f: $bad" "$(sed -n '1,20p' "$f")
note: the whole file is quarantined; if it also holds valid stanzas, edit it by hand instead" "$f"
    fi
  done
  for f in /etc/apt/*.txt /etc/apt/*.save /etc/apt/sources.list.d/*.save /etc/apt/*.bak /etc/apt/sources.list.d/*.bak; do
    [ -f "$f" ] || continue
    if grep -Eq '^(deb|URIs:)' "$f" 2>/dev/null; then
      EMIT_RISK=low emit apt.source_file "$f" "Stray APT file holding repository lines: $f" "$(sed -n '1,10p' "$f")" "$f"
    fi
  done

  miss=""
  [ "$have_main" = "1" ] || miss+="main "
  [ "$have_sec" = "1" ] || miss+="security "
  [ "$have_upd" = "1" ] || miss+="updates "
  if [ -n "$miss" ]; then
    emit apt.official_missing official "No active official Debian 12 source for: $miss" "missing: $miss" $miss
  fi

  ev=$(grep -nHE 'AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories|AllowWeakRepositories|Acquire::(http|https|ftp)::Proxy|Verify-Peer[^;]*false|Verify-Host[^;]*false' \
        /etc/apt/apt.conf /etc/apt/apt.conf.d/* 2>/dev/null | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(//|#)')
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    f=${line%%:*}; rest=${line#*:}; n=${rest%%:*}; body=${rest#*:}
    if printf '%s' "$body" | grep -Eq '"(false|0|no)"[[:space:]]*;' && printf '%s' "$body" | grep -Eq 'Allow'; then continue; fi
    emit_line apt.conf_insecure "APT option weakens package verification or redirects downloads" "$f" "$n" "$body" "" "//"
  done <<< "$ev"

  for f in /etc/apt/preferences /etc/apt/preferences.d/*; do
    [ -f "$f" ] || continue
    if grep -Eq '^Pin-Priority:[[:space:]]*(-[0-9]+|1[0-9]{3,})' "$f"; then
      emit apt.pin "$f" "APT pin file forces or blocks package versions: $f" "$(grep -vE '^[[:space:]]*(#|$)' "$f" | sed -n '1,15p')" "$f"
    fi
  done
  if [ -s /etc/apt/trusted.gpg ]; then
    emit apt.key /etc/apt/trusted.gpg "Legacy keyring /etc/apt/trusted.gpg is not empty (trusts keys for ALL repositories)" "$(ls -l /etc/apt/trusted.gpg)" /etc/apt/trusted.gpg
  fi
  for f in /etc/apt/trusted.gpg.d/*; do
    [ -f "$f" ] || continue
    is_owned "$f" && continue
    emit apt.key "$f" "Non-packaged APT trust key: $f" "$(ls -l -- "$f")" "$f"
  done

  while IFS= read -r v; do
    [ -n "$v" ] || continue
    emit apt.held "$v" "Package '$v' is held back from updates" "apt-mark showhold: $v" "$v"
  done < <(apt-mark showhold 2>/dev/null)

  ev=""
  [ -n "${PKG_INST[unattended-upgrades]:-}" ] || ev+="unattended-upgrades is not installed; "
  v=$(apt-config dump 2>/dev/null | sed -n 's/^APT::Periodic::Update-Package-Lists "\(.*\)";/\1/p' | tail -n 1)
  [ "${v:-0}" != "0" ] || ev+="APT::Periodic::Update-Package-Lists is '${v:-unset}'; "
  v=$(apt-config dump 2>/dev/null | sed -n 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";/\1/p' | tail -n 1)
  [ "${v:-0}" != "0" ] || ev+="APT::Periodic::Unattended-Upgrade is '${v:-unset}'; "
  for v in apt-daily.timer apt-daily-upgrade.timer; do
    case "$(systemctl is-enabled "$v" 2>/dev/null)" in enabled|static) ;; *) ev+="$v is not enabled; " ;; esac
  done
  if [ -n "$ev" ]; then
    emit apt.auto_updates auto "Automatic security updates are not fully enabled" "$ev"
  fi
}

_scan_prohibited() {
  local p cat
  gate_ok services || { inv packages "README not confirmed: prohibited-software findings are suppressed"; return 0; }
  for cat in attack p2p games ambiguous; do
    case "$cat" in
      attack) set -- $PKG_ATTACK ;;
      p2p) set -- $PKG_P2P ;;
      games) set -- $PKG_GAMES ;;
      *) set -- $PKG_AMBIGUOUS ;;
    esac
    for p in "$@"; do
      [ -n "${PKG_INST[$p]:-}" ] || continue
      in_list "$p" "${CFG_ALLOWED_PKGS[@]}" && continue
      pkg_required "$p" && continue
      case "$cat" in
        attack) emit pkg.prohibited "$p" "Attack/cracking/scanning tool installed: $p" "$(dpkg-query -W -f='${Package} ${Version}: ${binary:Summary}' "$p" 2>/dev/null)" "$p" ;;
        games) emit pkg.prohibited "$p" "Game installed: $p" "$(dpkg-query -W -f='${Package} ${Version}: ${binary:Summary}' "$p" 2>/dev/null)" "$p" ;;
        p2p) EMIT_TIER=4 emit pkg.prohibited "$p" "File-sharing client installed: $p" "$(dpkg-query -W -f='${Package} ${Version}: ${binary:Summary}' "$p" 2>/dev/null)" "$p" ;;
        *) EMIT_TIER=4 EMIT_RISK=high emit pkg.prohibited "$p" "Dual-use tool installed: $p (legitimate on many systems; check the README)" "$(dpkg-query -W -f='${Package} ${Version}: ${binary:Summary}' "$p" 2>/dev/null)" "$p" ;;
      esac
    done
  done
  for p in $(dpkg -S /usr/games/* 2>/dev/null | cut -d: -f1 | tr ',' '\n' | tr -d ' ' | sort -u); do
    [ -n "${PKG_INST[$p]:-}" ] || continue
    in_list "$p" "${CFG_ALLOWED_PKGS[@]}" && continue
    EMIT_TIER=4 emit pkg.prohibited "$p" "Package installs programs in /usr/games: $p" "$(dpkg-query -W -f='${Package} ${Version}: ${binary:Summary}' "$p" 2>/dev/null)" "$p"
  done
}

_scan_integrity() {
  local line flags path p n up
  if [ "${CPKIT_FAST:-0}" = "1" ]; then inv packages "CPKIT_FAST=1: dpkg -V and media scans skipped"; return 0; fi
  while IFS= read -r line; do
    flags=${line%% *}
    path=$(printf '%s' "$line" | sed -E 's/^[^ ]+ +(c +)?//')
    case "$line" in
      *" c /etc/init.d/"*) continue ;;   # reported by the persistence module (initd.modified)
      *" c /"*) inv packages "modified config file (normal on a configured system): $path"; continue ;;
      missing*) inv packages "packaged file missing: $path"; continue ;;
    esac
    case "$flags" in *5*) ;; *) continue ;; esac
    is_scoring_path "$path" && continue
    p=$(pkg_of "$path")
    [ -n "$p" ] || continue
    emit pkg.modified_file "$path" "Packaged file differs from what '$p' shipped: $path" "$line
$(ls -l -- "$path" 2>/dev/null)
$(head -c 300 -- "$path" 2>/dev/null | tr -cd '[:print:]\n' | sed -n '1,6p')" "$p"
  done < <(dpkg -V 2>/dev/null)

  n=0
  while IFS= read -r line; do
    p=${line%%/*}
    n=$((n + 1))
    [ "$n" -le 40 ] || break
    emit pkg.not_from_repo "$p" "Installed package '$p' is not offered by any configured repository" "$line
(this is expected if the package lists are stale; run apt-get update on the VM and audit again)"
  done < <(apt list --installed 2>/dev/null | grep -E '\[installed,local\]')

  up=$(apt list --upgradable 2>/dev/null | grep -c '/')
  if [ "${up:-0}" -gt 0 ]; then
    emit pkg.updates_pending all "$up package update(s) pending (from the current package lists)" \
      "$(apt list --upgradable 2>/dev/null | grep '/' | sed -n '1,25p')
note: lists may be stale; the fix runs apt-get update first"
    while IFS= read -r line; do
      p=${line%%/*}
      case "$p" in
        openssh-server|openssh-client|firefox-esr|chromium|apache2|nginx|vsftpd|mariadb-server|samba|bind9|docker.io|php*|sudo|libpam-modules)
          emit pkg.service_update "$p" "Update available for $p" "$line" "$p" ;;
      esac
    done < <(apt list --upgradable 2>/dev/null | grep '/')
  fi
}

_scan_files() {
  local f n=0
  [ "${CPKIT_FAST:-0}" = "1" ] && return 0
  while IFS= read -r f; do
    n=$((n + 1))
    if [ "$n" -gt 300 ]; then inv packages "more than 300 non-packaged media files; listing truncated"; break; fi
    emit files.media "$f" "Non-packaged media file: $f" "$(ls -l -- "$f")" "$f"
  done < <(find / \( "${FIND_PRUNE[@]}" -o -path '*/dist-packages' -o -path '*/site-packages' -o -path /usr/share -o -path /usr/lib -o -name .cache \) -prune \
             -o -type f -regextype posix-extended -iregex "$MEDIA_RE" -print 2>/dev/null | not_owned_filter)
  while IFS= read -r f; do
    emit files.tool "$f" "Non-packaged attack-tool file: $f" "$(ls -l -- "$f")" "$f"
  done < <(find /home /root /opt /srv /tmp /var/tmp /usr/local /var/www -type f -regextype posix-extended -iregex "$TOOLFILE_RE" -print 2>/dev/null | not_owned_filter | head -n 100)
}

mod_packages_detect() {
  _pkgs_load
  _scan_apt
  _scan_prohibited
  _scan_integrity
  _scan_files
}

# ------------------------------ fixers ---------------------------------------

fxm_apt_add_official() {
  local w content f=/etc/apt/sources.list.d/cpkit-debian.list
  fx_begin || return $?
  # content is built first: a fixer must not run at the end of a pipeline (subshell
  # would lose the backup/journal sequence counters)
  content=""
  if [ -f "$f" ]; then content=$(cat -- "$f"); fi
  for w in "$@"; do
    case "$w" in
      main) content+=$'\n'"deb http://deb.debian.org/debian bookworm main contrib non-free non-free-firmware" ;;
      updates) content+=$'\n'"deb http://deb.debian.org/debian bookworm-updates main contrib non-free non-free-firmware" ;;
      security) content+=$'\n'"deb http://security.debian.org/debian-security bookworm-security main contrib non-free non-free-firmware" ;;
    esac
  done
  content=$(printf '%s\n' "$content" | grep . | sort -u)
  fx_write_file "$f" 644 <<< "$content"
}

fxm_apt_unhold() {
  fx_begin || return $?
  apt-mark showhold 2>/dev/null | grep -Fxq -- "$1" || return 3
  run apt-mark unhold "$1" >/dev/null || return 1
  jr_add "released hold on $1" apt_hold "$1"
}

fxm_auto_updates() {
  local t
  fx_begin || return $?
  fx_pkg_install unattended-upgrades || return 1
  fx_write_file /etc/apt/apt.conf.d/20auto-upgrades 644 <<'EOF' || return 1
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
  for t in apt-daily.timer apt-daily-upgrade.timer; do
    case "$(systemctl is-enabled "$t" 2>/dev/null)" in enabled|static) ;; *) fx_unit_enable "$t" ;; esac
  done
  if apt-config dump 2>/dev/null | grep -Eq '^APT::Periodic::(Update-Package-Lists|Unattended-Upgrade) "0";'; then
    ui_warn "another file in /etc/apt/apt.conf.d still sets a periodic value to 0; check: grep -r Periodic /etc/apt/apt.conf.d"
    return 4
  fi
  return 0
}

fxm_pkg_reinstall() {
  local p=$1
  fx_begin || return $?
  [[ $p =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || return 1
  pkg_installed "$p" || return 3
  apt_update_once
  if ! DEBIAN_FRONTEND=noninteractive run apt-get install --reinstall "${APT_OPTS[@]}" "$p"; then ui_err "reinstall of $p failed"; return 1; fi
  jr_add "reinstalled $p" manual "the tampered file was overwritten by the package's copy; no automatic undo"
  run systemctl daemon-reload
  return 0
}

fxm_pkg_upgrade() {
  local p=$1
  fx_begin || return $?
  [[ $p =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || return 1
  pkg_installed "$p" || return 3
  apt_update_once
  if ! DEBIAN_FRONTEND=noninteractive run apt-get install --only-upgrade "${APT_OPTS[@]}" "$p"; then ui_err "upgrade of $p failed"; return 1; fi
  jr_add "upgraded $p" manual "package upgrades are not reversible by rollback"
}

fxm_upgrade_all() {
  fx_begin || return $?
  ui_warn "A full package upgrade can take a long time and is not reversible."
  ask_yn "  Run apt-get upgrade now?" n || return 1
  apt_update_once || return 1
  if ! DEBIAN_FRONTEND=noninteractive run apt-get upgrade "${APT_OPTS[@]}"; then ui_err "apt-get upgrade failed"; return 1; fi
  jr_add "apt-get upgrade" manual "package upgrades are not reversible by rollback"
  if have sshd && ! sshd -t >/dev/null 2>&1; then ui_err "sshd configuration no longer validates after the upgrade: check it now"; fi
  return 0
}
