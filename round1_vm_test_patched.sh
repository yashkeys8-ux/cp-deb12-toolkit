#!/usr/bin/env bash
set -u
set -o pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
shopt -s nullglob

# Answers always come from the keyboard, even inside loops that read a list on stdin.
ask() {
    local answer
    read -r -p "$* [y/N]: " answer < /dev/tty || { echo; echo '[!] No keyboard input. Stopping.' >&2; exit 1; }
    [[ ${answer,,} == y || ${answer,,} == yes ]]
}

# Only edit configuration through a stable, privileged directory.
safe_parent() {
    local dir=${1%/*} meta uid mode
    while [[ -n $dir ]]; do
        [[ -d $dir && ! -L $dir ]] || return 1
        meta=$(stat -c '%u %a' -- "$dir") || return 1
        read -r uid mode <<< "$meta"
        [[ $uid == 0 ]] && (( !(8#$mode & 022) )) || return 1
        dir=${dir%/*}
    done
}
safe_config() {
    local path meta uid mode
    for path; do
        if ! safe_parent "$path" || [[ -L $path ]] ||
           { [[ -e $path ]] && ! { [[ -f $path ]] && [[ $(stat -c %h -- "$path") == 1 ]]; }; }; then
            printf '[!] Unsafe configuration path, review manually: %q\n' "$path" >&2
            return 1
        fi
        if [[ -e $path ]]; then
            meta=$(stat -c '%u %a' -- "$path") || return 1
            read -r uid mode <<< "$meta"
            if [[ $uid != 0 ]] || (( 8#$mode & 022 )); then
                printf '[!] Untrusted configuration ownership or write permissions: %q\n' "$path" >&2
                return 1
            fi
        fi
    done
}
replace_contents() {
    local source=$1 dest=$2 temp
    temp=$(mktemp -- "$dest.round1-XXXXXXXX") || return 1
    if cp --preserve=all -- "$dest" "$temp" && cat -- "$source" > "$temp" &&
       mv -fT -- "$temp" "$dest"; then return 0; fi
    rm -f -- "$temp"
    return 1
}
restore_config() {
    local saved=$1 dest=$2
    if [[ -n $saved ]]; then
        cp -aT -- "$saved" "$dest" && cmp -s -- "$saved" "$dest" &&
            [[ $(stat -c '%u:%g:%a' -- "$saved") == "$(stat -c '%u:%g:%a' -- "$dest")" ]] && return 0
    else
        rm -f -- "$dest" && [[ ! -e $dest && ! -L $dest ]] && return 0
    fi
    printf '[!] ROLLBACK FAILED: %q (backup %q)\n' "$dest" "$saved" >&2
    return 1
}

# Every backup keeps its original path underneath the private backup folder.
backup() {
    local file=$1
    case $file in /etc/*|/usr/share/pam-configs/*)
        if [[ -d $file ]]; then safe_parent "$file/child" || return 1
        else safe_config "$file" || return 1; fi ;;
    esac
    SAVED="$BACKUP_DIR${file}.$(date +%H%M%S%N)"
    mkdir -p -- "$(dirname -- "$SAVED")" || return 1
    cp -a -- "$file" "$SAVED" || return 1
    printf '[+] Backup: %s\n' "$SAVED"
}

# Replace an active setting, or append it if missing. Comments stay comments.
set_value() {
    local file=$1 key=$2 value=$3 separator=${4:-' '} pattern
    pattern=${key//./\\.}
    if grep -Eiq "^[[:blank:]]*$pattern([[:blank:]]|=)" "$file"; then
        # \001 is the sed delimiter because the regex itself uses "|".
        sed -i -E "s"$'\001'"^[[:blank:]]*$pattern([[:blank:]]*=[[:blank:]]*|[[:blank:]]+).*"$'\001'"$key$separator$value"$'\001'"I" "$file"
    else
        [[ $? == 1 ]] || return 1
        printf '\n%s%s%s\n' "$key" "$separator" "$value" >> "$file"
    fi
}

human_users() {
    # Includes low-UID accounts with a login shell, such as the hidden training user.
    awk -F: '$3 > 0 && $3 < 65534 && ($3 >= 1000 || $7 ~ /\/(bash|sh|dash|zsh|ksh|fish)$/) {print $1}' /etc/passwd
}

select_admin() {
    local uid
    uid=$(id -u "$MAIN_USER" 2>/dev/null) || uid=0
    if [[ -z $MAIN_USER || $MAIN_USER == root || ! $uid =~ ^[1-9][0-9]*$ ]]; then
        read -r -p 'Enter the authorized non-root administrator to preserve (Enter cancels): ' MAIN_USER < /dev/tty || return 1
        [[ $MAIN_USER =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ && $MAIN_USER != root ]] &&
            [[ $(id -u "$MAIN_USER") =~ ^[1-9][0-9]*$ ]] || { MAIN_USER=''; return 1; }
    fi
}
check_sudo_access() {
    # List authorization only. Never start a shell as the administrator.
    sudo -n -l -U "$MAIN_USER" -u root /bin/sh >/dev/null
}

snapshot_accounts() {
    local file
    [[ $saved_accounts == no ]] || return 0
    for file in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do backup "$file" || return 1; done
    saved_accounts=yes
}

revoke_admin_groups() {
    local user=$1 group before after failed=no
    before=$(id -nG "$user") || return 1
    for group in sudo admin; do
        [[ " $before " == *" $group "* ]] || continue
        gpasswd -d "$user" "$group" || { failed=yes; break; }
    done
    after=$(id -nG "$user") || { echo "[!] Cannot verify $user after revocation. Check account backups."; return 1; }
    if [[ $failed == no && " $after " != *' sudo '* && " $after " != *' admin '* ]]; then return 0; fi
    echo "[!] Revocation incomplete. Restoring original administrative memberships for $user."
    for group in sudo admin; do
        if [[ " $before " == *" $group "* && " $after " != *" $group "* ]]; then
            gpasswd -a "$user" "$group" || echo "[!] Failed to restore $group for $user."
        fi
    done
    after=$(id -nG "$user") || after='<unreadable>'
    echo "[*] $user groups now: $after (before: $before)"
    return 1
}

# Only passwd and group are needed to display identities and memberships.
audit_account_files() {
    local file meta mode gid shadow_gid failed=0 group_ok=no
    for file in /etc/passwd /etc/group /etc/shadow /etc/gshadow; do
        if ! safe_parent "$file"; then
            echo "[!] Unsafe parent directory for $file. Review manually."
        elif [[ -L $file ]]; then
            echo "[!] $file is a symbolic link. Review manually."
        elif [[ ! -e $file ]]; then
            echo "[!] Missing required file $file. Review manually."
        elif [[ ! -f $file || ! -r $file || $(stat -c %h -- "$file") != 1 ]]; then
            echo "[!] Cannot verify $file as a readable, single-link regular file. Review manually."
        elif ! safe_config "$file"; then
            stat -c '[!] %n has owner UID %u and mode %a. Check ownership and write permissions in option 17.' -- "$file"
        elif [[ $file == /etc/shadow || $file == /etc/gshadow ]]; then
            meta=$(stat -c '%a %g' -- "$file") || { echo "[!] Cannot inspect $file."; return 1; }
            read -r mode gid <<< "$meta"
            # Both root-only files and Debian's root:shadow group access are valid.
            if (( !(8#$mode & 004) )); then
                if (( !(8#$mode & 040) || gid == 0 )); then continue; fi
                if [[ $group_ok == yes ]] && shadow_gid=$(getent group shadow | cut -d: -f3) &&
                   [[ $gid == "$shadow_gid" ]]; then continue; fi
            fi
            echo "[!] $file has public or unverified group read access. Review it in option 17."
        elif [[ ! -s $file ]]; then
            echo "[!] $file is empty. Review manually."
        else
            if [[ $file == /etc/group ]]; then group_ok=yes; fi
            continue
        fi
        failed=1
    done
    return "$failed"
}

prepare_account_change() {
    # snapshot_accounts only backs up once. Check again even on subsequent writes.
    audit_account_files && snapshot_accounts && audit_account_files
}

audit_users() {
    local user choice saved_accounts=no restricted=no users uid groups
    if ! audit_account_files; then
        echo '[!] Account changes disabled. Correct the reported problems and rerun option 1.'
        safe_config /etc/passwd && [[ -s /etc/passwd && -r /etc/passwd ]] ||
            { echo '[!] Cannot reliably inspect /etc/passwd. Stopping the account audit.'; return 1; }
        restricted=yes
    fi
    users=$(human_users) || { echo '[!] Cannot enumerate local accounts.'; return 1; }
    echo 'UID 0 accounts (normally only root):'
    awk -F: '$3 == 0 {print "  " $1}' /etc/passwd || return 1
    if [[ $restricted == yes ]]; then
        echo '[*] Read-only account review. The audit is incomplete.'
        if ! safe_config /etc/group || [[ ! -s /etc/group || ! -r /etc/group ]]; then
            printf 'Group information unavailable. Local login candidates:\n%s\n' "$users"
            return 1
        fi
    fi
    select_admin || { echo "Administrator identity unverified. Review canceled."; return 1; }
    [[ $restricted == yes ]] || echo 'Use the README to decide who belongs here. Deleted accounts keep their home files.'

    while IFS= read -r user; do
        [[ -n $user ]] || continue
        [[ $user =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ ]] || { echo "Review unusual account name: $user"; continue; }
        if [[ $user == "$MAIN_USER" ]]; then echo "[*] Keeping your current account: $user"; continue; fi
        if ! uid=$(id -u "$user") || ! groups=$(id -nG "$user"); then
            echo "[!] Cannot verify identity or groups for $user. Review incomplete."
            return 1
        fi
        printf '\nUser: %s | UID: %s | Groups: %s\n' "$user" "$uid" "$groups"
        [[ $restricted == no ]] || continue
        if ask "Would you like to delete user '$user'?"; then
            prepare_account_change || return 1
            deluser "$user" || return 1
            continue
        fi
        read -r -p "Administrator access for '$user' [Keep/Grant/Revoke, default Keep]: " choice < /dev/tty || return
        case ${choice,,} in
            grant) prepare_account_change || return 1; usermod -aG sudo "$user" || return 1 ;;
            revoke)
                ask "Confirm removal of '$user' from sudo and admin groups?" || continue
                prepare_account_change || return 1
                revoke_admin_groups "$user" || return 1
                ;;
            *) echo "[*] Kept administrator access as-is for $user." ;;
        esac
    done <<< "$users"
    echo '[*] Custom sudoers grants are separate from sudo/admin group membership.'
    [[ $restricted == no ]]
}

# ---------------------------------------------------------------- Services
# Written by: Christopher Gholmieh
# Review candidates. Globs are allowed. Names with no service on this machine are skipped.
MALICIOUS_SERVICE_CONSTANTS=(
    # Freeciv:
    "freeciv-server" "freeciv-data" "freeciv*"
    # Mail:
    "postfix" "exim4" "dovecot"
    # Web / proxy:
    "apache2" "nginx" "squid"
    # FTP / file transfer:
    "vsftpd" "proftpd" "pure-ftpd" "rsync" "tftpd-hpa"
    # Printing / discovery:
    "cups" "cups-browsed" "avahi-daemon" "bluetooth"
    # DHCP / DNS:
    "isc-dhcp-server" "isc-dhcp-server6" "dnsmasq" "bind9" "named"
    # File sharing:
    "nfs-server" "nfs-kernel-server" "autofs" "smbd" "nmbd" "samba-ad-dc"
    # Directory / RPC / NIS:
    "slapd" "rpcbind" "nis" "ypserv" "ypbind"
    # Monitoring / super-servers:
    "snmpd" "xinetd" "openbsd-inetd" "inetutils-inetd"
    # Remote access:
    "sshd" "telnetd" "x11vnc"
)
SERVICE_LOG=/var/backups/round1-disabled-services.log
REQUIRED_SERVICES=()


# sshd -> ssh.service, apache2 -> apache2.service, and so on.
canonical_unit() {
    local name=$1 id load
    case $name in *.service|*.socket|*.path|*.timer) ;; *) name+=.service ;; esac
    load=$(systemctl show -p LoadState --value -- "$name") || return 1
    [[ $load == loaded || $load == masked ]] || return 1
    id=$(systemctl show -p Id --value -- "$name") || return 1
    [[ $id =~ ^[a-zA-Z0-9_.:@\\-]+\.(service|socket|path|timer)$ ]] || return 1
    printf '%s\n' "$id"
}

# Use systemd's trigger relationships as well as installed same-name units.
companion_units() {
    local unit=$1 listing related names base name rest canonical
    local -A found=()
    local -a activation=()
    local relationships line id= target
    listing=$(systemctl list-unit-files --type=socket,path,timer --no-legend --no-pager) || return 1
    related=$(systemctl show -p TriggeredBy --value -- "$unit") || return 1
    names=$(systemctl show -p Names --value -- "$unit") || return 1
    for name in $related; do
        case $name in *.socket|*.path|*.timer) found[$name]=1 ;; *) return 1 ;; esac
    done
    while read -r name rest; do
        [[ -z $name || $name == *@.* ]] || activation+=("$name")
        for base in $unit $names; do
            case $name in "${base%.service}.socket"|"${base%.service}.path"|"${base%.service}.timer") found[$name]=1 ;; esac
        done
    done <<< "$listing"
    # A disabled, differently named socket may be unloaded until queried.
    # Load the installed activators in one read-only query and inspect Triggers.
    if (( ${#activation[@]} )); then
        relationships=$(systemctl show -p Id -p Triggers -- "${activation[@]}") || return 1
        local triggers=
        while IFS= read -r line; do
            case $line in
                Id=*) id=${line#Id=} ;;
                Triggers=*) triggers=${line#Triggers=} ;;
                '') if [[ -n $id ]]; then
                        for target in $triggers; do
                            for base in $unit $names; do
                                [[ $target != "$base" ]] || found[$id]=1
                            done
                        done
                    fi
                    id= triggers= ;;
            esac
        done <<< "$relationships"$'\n'
    fi
    for name in "${!found[@]}"; do
        canonical=$(canonical_unit "$name") || return 1
        printf '%s\n' "$canonical"
    done | sort -u
}

ssh_session() {
    local pid=$$ comm
    [[ -z ${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-} ]] || return 0
    while [[ $pid =~ ^[1-9][0-9]*$ && $pid != 1 ]]; do
        read -r comm < "/proc/$pid/comm" || return 0
        [[ $comm != sshd* ]] || return 0
        pid=$(awk '/^PPid:/ {print $2}' "/proc/$pid/status") || return 0
    done
    return 1
}

ask_required_services() {
    local reply name unit service companions other
    local -a names=() resolved=()
    echo 'Enter all README-required service or activation unit names.'
    read -r -p 'Required units (e.g. sshd cups.socket), Enter for none: ' reply < /dev/tty || return 1
    read -r -a names <<< "$reply"
    if ssh_session; then names+=(ssh); fi
    for name in "${names[@]}"; do
        [[ $name =~ ^[a-zA-Z0-9_@.:-]+$ ]] || { echo "Unrecognized unit: $name"; return 1; }
        [[ $name != sshd && $name != sshd.service ]] || name=ssh.service
        unit=$(canonical_unit "$name") || { echo "Cannot resolve required unit $name. Review canceled."; return 1; }
        resolved+=("$unit")
    done
    # Follow explicit service dependencies too, including those outside the package graph.
    local -A visited=()
    local -a dependencies=()
    local index dependency targets
    for ((index=0; index<${#resolved[@]}; index++)); do
        unit=${resolved[index]}
        [[ -z ${visited[$unit]:-} ]] || continue
        visited[$unit]=1
        dependencies+=("$unit")
        targets=$(systemctl show -p Requires -p Requisite -p BindsTo -p Wants --value -- "$unit") || return 1
        for dependency in $targets; do
            case $dependency in
                *.service|*.socket|*.path|*.timer)
                    other=$(canonical_unit "$dependency") ||
                        { echo "Cannot resolve dependency $dependency of $unit."; return 1; }
                    resolved+=("$other") ;;
            esac
        done
        if [[ $unit == *.service ]]; then
            companions=$(companion_units "$unit") || return 1
            for other in $companions; do resolved+=("$other"); done
        else
            targets=$(systemctl show -p Triggers --value -- "$unit") || return 1
            [[ -n $targets ]] || targets="${unit%.*}.service"
            for other in $targets; do
                [[ $other == *.service ]] || continue
                service=$(canonical_unit "$other") || return 1
                resolved+=("$service")
            done
        fi
    done
    REQUIRED_SERVICES=("${dependencies[@]}")
}

is_required() {
    local unit name
    for unit in "$@"; do
        for name in "${REQUIRED_SERVICES[@]}"; do [[ $name != "$unit" ]] || return 0; done
        if [[ $unit =~ ^sshd?(@.*)?\.(service|socket|path|timer)$ ]] && ssh_session; then return 0; fi
    done
    return 1
}

describe_unit() {
    local unit=$1 path pkg pid listeners companion
    printf '\n==================================================\n'
    printf 'Service:     %s\n' "$unit"
    printf 'Description: %s\n' "$(systemctl show -p Description --value -- "$unit")"
    printf 'Running:     %s | Starts at boot: %s\n' \
        "$(systemctl is-active -- "$unit")" "$(systemctl is-enabled -- "$unit" 2>/dev/null)"
    path=$(systemctl show -p FragmentPath --value -- "$unit")
    if [[ -n $path ]]; then
        pkg=$(dpkg -S -- "$path" 2>/dev/null || dpkg -S -- "${path#/usr}" 2>/dev/null)
        pkg=${pkg%%:*}
    fi
    printf 'Package:     %s\n' "${pkg:-package owner unknown}"
    companion=${companions//$'\n'/ }
    [[ -z $companion ]] || printf 'Also starts: %s\n' "$companion"
    pid=$(systemctl show -p MainPID --value -- "$unit")
    if [[ $pid =~ ^[1-9][0-9]*$ ]]; then
        listeners=$(ss -ltnupH 2>/dev/null | grep -F "pid=$pid," | awk '{print "  " $1 " " $5}')
        printf 'Listening:\n%s\n' "${listeners:-  (no open network ports)}"
    fi
}

# Older journals sometimes contain a spurious "unknown" on the next line
# after a valid nonzero systemctl result. Only accept unambiguous records.
read_service_log() {
    [[ -e $SERVICE_LOG ]] || return 0
    awk '
        /^[0-9][0-9][0-9][0-9]-/ {
            if (record != "") print record
            record=$0
            next
        }
        /^unknown( |$)/ && record != "" {sub(/^unknown */, ""); if (length) record=record " " $0; next}
        {exit 1}
        END {if (record != "") print record}
    ' "$SERVICE_LOG"
}

valid_unit_state() {
    case $1 in enabled|enabled-runtime|disabled|static|indirect|generated|masked|masked-runtime) ;;
        *) return 1 ;;
    esac
    [[ $2 == active || $2 == inactive ]]
}

# The same lock protects snapshot creation, systemctl changes and restoration.
disable_unit() (
    local unit=$1 mask=$2 u boot running companions journal stamp tmp preview=
    local -a units=() records=()
    local -A initial=()
    safe_config "$SERVICE_LOG" "$SERVICE_LOG.lock" || return 1
    exec 9>>"$SERVICE_LOG.lock" && flock -x 9 || return 1
    journal=$(read_service_log) || { echo '[!] Cannot read rollback journal.'; return 1; }
    companions=$(companion_units "$unit") || { echo "[!] Cannot enumerate activation units for $unit."; return 1; }
    if [[ -n $companions ]]; then mapfile -t units <<< "$companions"; fi
    units+=("$unit")
    [[ $companions == "${3-$companions}" ]] || { echo 'Activation plan changed. Review again.'; return 1; }
    is_required "${units[@]}" && { echo 'Protected unit. Skipped.'; return 1; }
    stamp=$(date +%F_%T.%N)
    for u in "${units[@]}"; do
        if awk -v u="$u" '$2==u {found=1} END {exit !found}' <<< "$journal"; then
            echo "[!] $u already has a pending snapshot. Review option 27 first."
            return 1
        fi
        boot=$(systemctl is-enabled -- "$u" 2>/dev/null)
        running=$(systemctl is-active -- "$u" 2>/dev/null)
        valid_unit_state "$boot" "$running" || {
            echo "[!] Cannot safely restore $u (boot=$boot running=$running). Skipping this group."
            return 1
        }
        if [[ $running == active && $boot == masked* ]]; then
            echo "[!] $u is active under a mask. Leaving this group for manual review."
            return 1
        fi
        local dependents linked member included
        dependents=$(systemctl show -p RequiredBy -p ConsistsOf -p BoundBy -p PropagatesStopTo --value -- "$u") || return 1
        for linked in $dependents; do
            included=no
            for member in "${units[@]}"; do [[ $member != "$linked" ]] || included=yes; done
            [[ $included == yes ]] || { echo "Stopping $u can also stop $linked. Review manually."; return 1; }
        done
        # Disable follows Also= recursively. Each such unit must already be in the snapshot.
        if [[ $boot != masked* && $boot != generated ]]; then
            local config also
            config=$(systemctl cat -- "$u") || return 1
            also=$(awk '
                /^[[:space:]]*[#;]/ {next}
                /^[[:space:]]*\[/ {install=($0 ~ /^[[:space:]]*\[Install\][[:space:]]*$/)}
                install && /\\$/ {exit 1}
                install && /^[[:space:]]*Also[[:space:]]*=/ {sub(/^[^=]*=/,""); print}
            ' <<< "$config") || { echo "Review continued install directives in $u manually."; return 1; }
            for linked in $also; do
                included=no
                for member in "${units[@]}"; do [[ $member != "$linked" ]] || included=yes; done
                [[ $included == yes ]] || { echo "Unreviewed Also= unit: $linked. Skipped."; return 1; }
            done
        fi
        preview+="$u $boot $running"$'\n'
        initial[$u]=$boot
        records+=("$stamp $u $boot $running")
    done
    [[ $# -lt 4 || $preview == "$4" ]] || { echo 'Service state changed since approval. Review again.'; return 1; }
    tmp=$(mktemp -- "$SERVICE_LOG.XXXXXXXX") || { echo '[!] Cannot create rollback journal.'; return 1; }
    if ! { [[ ! -e $SERVICE_LOG ]] || cat -- "$SERVICE_LOG" > "$tmp"; } ||
       ! printf '%s\n' "${records[@]}" >> "$tmp" || ! mv -fT -- "$tmp" "$SERVICE_LOG"; then
        rm -f -- "$tmp"; echo '[!] Cannot save rollback state.'; return 1
    fi
    systemctl stop -- "${units[@]}" || return 1
    for u in "${units[@]}"; do
        boot=$(systemctl is-enabled -- "$u" 2>/dev/null)
        valid_unit_state "$boot" inactive || { echo "Cannot read enablement of $u; snapshot retained."; return 1; }
        case $boot in
            enabled) systemctl disable -- "$u" || return 1 ;;
            enabled-runtime) systemctl --runtime disable -- "$u" || return 1 ;;
        esac
    done
    [[ $mask == no ]] || systemctl mask -- "${units[@]}" || return 1
    for u in "${units[@]}"; do
        running=$(systemctl is-active -- "$u")
        boot=$(systemctl is-enabled -- "$u")
        printf '[*] %s: running=%s boot=%s\n' "$u" "$running" "$boot"
        local expected=${initial[$u]}
        case $expected in enabled|enabled-runtime) expected=disabled ;; esac
        [[ $mask == no ]] || expected=masked
        [[ $running == inactive && $boot == "$expected" ]] ||
            { echo "Unexpected final state for $u; rollback snapshot retained."; return 1; }
    done
)

audit_services() {
    local inventory entry raw state unit companions u line result=0
    local -a affected=()
    local -A seen=()
    ask_required_services || { echo '[!] Required-unit discovery failed. No changes.'; return 1; }
    inventory=$(systemctl list-unit-files --type=service --no-legend --no-pager) || return 1
    printf '%s\n' "$inventory" > "$BACKUP_DIR/service-states-$(date +%H%M%S%N).txt" || return 1
    for entry in "${MALICIOUS_SERVICE_CONSTANTS[@]}" ssh; do
        if [[ $entry == freeciv-data ]]; then echo '[*] freeciv-data is reviewed in option 3.'; continue; fi
        while read -r raw state line; do
            [[ $raw == ${entry}.service && $raw != *@.service && $raw != freeciv-data.service ]] || continue
            unit=$(canonical_unit "$raw") || { echo "Cannot resolve $raw. Skipped."; continue; }
            [[ -z ${seen[$unit]:-} ]] || continue
            seen[$unit]=1
            companions=$(companion_units "$unit") || { echo "Cannot enumerate activation units for $unit. Skipped."; continue; }
            affected=()
            [[ -z $companions ]] || mapfile -t affected <<< "$companions"
            affected+=("$unit")
            describe_unit "$unit"
            local preview='' boot running
            echo 'Units in this plan (running / enablement):'
            for u in "${affected[@]}"; do
                running=$(systemctl is-active -- "$u")
                boot=$(systemctl is-enabled -- "$u")
                preview+="$u $boot $running"$'\n'
                printf '  %s  %s / %s\n' "$u" "$running" "$boot"
            done
            if is_required "${affected[@]}"; then echo '[*] Protected by README or active SSH session.'; continue; fi
            echo 'SAY NO IF IT’S A CRITICAL SERVICE.'
            ask "Stop and disable the listed units for $unit?" || continue
            local mask=no
            if ask 'Also mask these exact units?'; then mask=yes; fi
            disable_unit "$unit" "$mask" "$companions" "$preview" || { echo '[!] Operation incomplete. Check messages and option 27.'; result=1; }
        done <<< "$inventory"
    done
    return "$result"
}

restore_unit() {
    local unit=$1 boot=$2 running=$3 current observed
    current=$(systemctl is-enabled -- "$unit" 2>/dev/null)
    if [[ $current != "$boot" ]]; then
        case $current in
            masked) systemctl unmask -- "$unit" || return 1 ;;
            masked-runtime) systemctl --runtime unmask -- "$unit" || return 1 ;;
        esac
        current=$(systemctl is-enabled -- "$unit" 2>/dev/null)
        if [[ $current != "$boot" ]]; then
            case $current in
                enabled) systemctl disable -- "$unit" || return 1 ;;
                enabled-runtime) systemctl --runtime disable -- "$unit" || return 1 ;;
            esac
            case $boot in
                enabled) systemctl enable -- "$unit" || return 1 ;;
                enabled-runtime) systemctl --runtime enable -- "$unit" || return 1 ;;
                masked) systemctl mask -- "$unit" || return 1 ;;
                masked-runtime) systemctl --runtime mask -- "$unit" || return 1 ;;
            esac
        fi
    fi
    observed=$(systemctl is-active -- "$unit")
    if [[ $observed != "$running" ]]; then
        if [[ $running == active ]]; then systemctl start -- "$unit" || return 1
        else systemctl stop -- "$unit" || return 1; fi
    fi
    current=$(systemctl is-enabled -- "$unit" 2>/dev/null)
    observed=$(systemctl is-active -- "$unit")
    printf '[*] %s: running=%s boot=%s (requested %s, %s)\n' "$unit" "$observed" "$current" "$running" "$boot"
    [[ $current == "$boot" && $observed == "$running" ]]
}

restore_services() (
    local stamp unit enabled active extra journal tmp running boot group row
    local -a rows=()
    safe_config "$SERVICE_LOG" "$SERVICE_LOG.lock" || return 1
    exec 9>>"$SERVICE_LOG.lock" && flock -x 9 || return 1
    [[ -s $SERVICE_LOG ]] || { echo 'No pending service snapshots.'; return; }
    journal=$(read_service_log) || { echo '[!] Cannot read rollback journal.'; return 1; }
    ask_required_services || { echo "Required-unit discovery failed. Snapshots retained."; return 1; }
    local remote companions result=0
    local -a ssh_units=()
    if ssh_session; then
        remote=$(canonical_unit ssh) || return 1
        companions=$(companion_units "$remote") || return 1
        ssh_units=("$remote")
        for unit in $companions; do ssh_units+=("$unit"); done
    fi
    for group in $(awk '!seen[$1]++ {print $1}' <<< "$journal"); do
        rows=()
        local eligible=yes
        while read -r stamp unit enabled active extra; do
            [[ $stamp == "$group" ]] || continue
            if [[ ! $unit =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.:@\\-]*\.(service|socket|path|timer)$ || -n $extra ]] || ! valid_unit_state "$enabled" "$active"; then
                echo "Invalid snapshot in $group. Retained for manual review."; eligible=no; break
            fi
            for remote in "${ssh_units[@]}"; do
                if [[ $remote == "$unit" ]]; then echo "Keeping SSH unit $unit during this session."; eligible=no; fi
            done
            if is_required "$unit"; then
                boot=$(systemctl is-enabled -- "$unit")
                running=$(systemctl is-active -- "$unit")
                if ! valid_unit_state "$boot" "$running" ||
                   [[ $active != active && $running != "$active" ]] ||
                   [[ $boot != "$enabled" && ( $enabled == masked* || $boot == enabled* && $enabled != enabled ) ]]; then
                    echo "Restore could disrupt required unit $unit. Snapshot retained."
                    eligible=no
                fi
            fi
            rows+=("$unit $enabled $active")
            printf '  Restore %s: boot=%s running=%s\n' "$unit" "$enabled" "$active"
        done <<< "$journal"
        [[ $eligible == yes ]] || { result=1; continue; }
        ask "Restore this saved service group ($group)?" || continue
        # Unmask the complete group before starting units with socket dependencies.
        for row in "${rows[@]}"; do
            read -r unit enabled active <<< "$row"
            boot=$(systemctl is-enabled -- "$unit")
            [[ $boot != "$enabled" ]] || continue
            case $boot in
                masked) systemctl unmask -- "$unit" || eligible=no ;;
                masked-runtime) systemctl --runtime unmask -- "$unit" || eligible=no ;;
            esac
        done
        [[ $eligible == yes ]] || { echo 'Unmask failed. Snapshots retained.'; result=1; continue; }
        for row in "${rows[@]}"; do
            read -r unit enabled active <<< "$row"
            restore_unit "$unit" "$enabled" "$active" || echo "Check final verification for $unit."
        done
        for row in "${rows[@]}"; do
            read -r unit enabled active <<< "$row"
            boot=$(systemctl is-enabled -- "$unit")
            running=$(systemctl is-active -- "$unit")
            if [[ $boot != "$enabled" || $running != "$active" ]]; then
                echo "Restore mismatch for $unit: $boot/$running (wanted $enabled/$active). Group retained."
                eligible=no
            fi
        done
        [[ $eligible == yes ]] || { result=1; continue; }
        tmp=$(mktemp -- "$SERVICE_LOG.XXXXXXXX") || return 1
        if read_service_log | awk -v stamp="$group" '$1 != stamp' > "$tmp" && mv -fT -- "$tmp" "$SERVICE_LOG"; then
            echo "Verified and restored service group $group."
        else
            rm -f -- "$tmp"; echo 'Could not retire verified snapshot.'; return 1
        fi
    done
    return "$result"
)

# ---------------------------------------------------------------- Malware / hacking tools
# Written by: Christopher Gholmieh
# The likeliest picks from Vanguard's list. Left out on purpose: openssh-client, cryptsetup*
# (needed to boot encrypted disks), lib* packages, wordlists, and defensive tools (yara, arpwatch, tiger).
MALICIOUS_PACKAGE_CONSTANTS=(
    # Password crackers:
    "john" "john-data" "hydra" "hydra-gtk" "hashcat" "hashcat-data" "ophcrack" "ophcrack-cli"
    "fcrackzip" "rarcrack" "sucrack" "sipcrack" "lcrack" "pyrit" "crunch" "cewl" "medusa" "chntpw"
    # Scanners / recon:
    "nmap" "zenmap" "ncat" "ndiff" "masscan" "zmap" "xprobe" "doona" "nikto" "sqlmap" "gobuster"
    "dirb" "dirbuster" "wpscan" "netdiscover" "nbtscan" "arp-scan" "hping3" "firewalk" "dnsenum" "dnsrecon"
    "theharvester" "recon-ng" "amass" "nuclei" "ffuf" "wfuzz" "commix" "uniscan" "wapiti"
    # Sniffing / spoofing:
    "wireshark" "wireshark-qt" "wireshark-gtk" "wireshark-common" "tshark" "tcpdump" "ettercap-text-only"
    "ettercap-graphical" "ettercap-common" "dsniff" "driftnet" "bettercap" "yersinia" "macchanger"
    "responder" "4g8"
    # Wireless:
    "aircrack-ng" "airgraph-ng" "kismet" "wifite" "reaver" "pixiewps" "fern-wifi-cracker" "wifiphisher"
    # Exploitation / backdoors:
    "metasploit-framework" "beef-xss" "set" "armitage" "impacket-scripts" "evil-winrm" "crackmapexec"
    "netcat-traditional" "netcat" "chisel" "logkeys" "goldeneye" "steghide" "stegcracker" "gophish"
    # Insecure remote access:
    "telnetd" "telnet" "rsh-client" "rsh-redone-client" "rshd" "rlogind" "rexecd" "fingerd" "talk"
    "tightvncserver" "x11vnc"
    "bloodhound" "koadic" "shellter" "airgeddon" "subfinder"
    # P2P / file sharing:
    "deluge" "deluge-gtk" "deluge-common" "amule" "linuxdcpp" "unworkable"
    # Games:
    "freeciv-server" "freeciv-client-gtk3" "freeciv-data" "minetest" "endless-sky" "endless-sky-data"
    "wesnoth" "hedgewars" "xbill" "bsdgames" "zangband" "pvpgn" "gnome-mahjongg" "gnome-sudoku"
    "gnome-mines" "aisleriot"
)
# Executables to look for when a tool was copied in by hand instead of installed with APT.
MALICIOUS_TOOL_NAMES=(nc ncat netcat nmap john hydra hashcat medusa ophcrack sqlmap nikto
    aircrack-ng msfconsole msfvenom ettercap tcpdump tshark wireshark responder chisel
    socat logkeys mimikatz pypykatz linpeas.sh pspy pspy64 crunch fcrackzip)

# Identify the owners of required unit files, local overrides and service executables.
protect_unit_packages() {
    local unit path files commands owners pkg deps
    local -a paths=()
    for unit in "${REQUIRED_SERVICES[@]}"; do
        path=$(systemctl show -p FragmentPath --value -- "$unit") && [[ -n $path ]] || return 1
        files=$(systemctl show -p DropInPaths --value -- "$unit") || return 1
        paths=("$path")
        for path in $files; do paths+=("$path"); done
        if [[ $unit == *.service ]]; then
            commands=$(systemctl show -p ExecStart -p ExecStartPre -p ExecStartPost -p ExecReload -p ExecStop -p ExecStopPost --value -- "$unit") || return 1
            while [[ $commands == *'path='* ]]; do
                commands=${commands#*path=}
                path=${commands%%[[:space:];]*}
                [[ $path == /* ]] || return 1
                paths+=("$path")
            done
        fi
        for path in "${paths[@]}"; do
            [[ $path =~ ^/[a-zA-Z0-9_./@:+-]+$ ]] || return 1
            owners=$(dpkg-query -S -- "$path" 2>/dev/null || dpkg-query -S -- "${path#/usr}" 2>/dev/null ||
                     dpkg-query -S -- "/usr$path" 2>/dev/null) || { echo "Unverified owner: $path"; return 1; }
            [[ $owners != *$'\n'* && $owners == *": "* ]] || return 1
            pkg=${owners%%: /*}
            [[ $pkg =~ ^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$ ]] || return 1
            protected[${pkg%%:*}]=1
            deps=$(apt-cache depends --installed --recurse --no-suggests --no-conflicts --no-breaks \
                    --no-replaces --no-enhances "$pkg") || return 1
            while read -r path; do
                [[ $path =~ ^[a-z0-9][a-z0-9.+-]*(:[a-z0-9-]+)?$ ]] && protected[${path%%:*}]=1
            done <<< "$deps"
        done
    done
    return 0
}

# Compare APT's locked, architecture-qualified dpkg transaction with the approved simulation.
make_apt_guard() {
    cat > "$1" <<'GUARD' || return 1
#!/bin/bash
set -eu -o pipefail
cd -- "${0%/*}"
read -r header && [[ $header == 'VERSION 3' ]] || exit 1
while IFS= read -r config && [[ -n $config ]]; do :; done
while read -r pkg old arch multi direction new newarch newmulti action extra; do
    if [[ -n $extra || $action != '**REMOVE**' || $new != - || $pkg != [a-z0-9]* ]]; then
        echo 'APT proposed a different action. Canceling before dpkg.' >&2
        touch changed
        exit 1
    fi
    policy=$(dpkg-query -W -f='${Essential}|${Protected}|${Priority}|${db:Status-Status}' "$pkg:$arch") || exit 1
    IFS='|' read -r essential protected priority status <<< "$policy"
    if [[ $status != installed || $essential == yes || $protected == yes ||
          $priority == important || $priority == required ]]; then
        echo "Package protection changed for $pkg:$arch. Canceling." >&2
        exit 1
    fi
    printf '%s:%s %s\n' "$pkg" "$arch" "$old"
done | sort -u > observed
if ! cmp -s approved observed; then
    echo 'APT transaction differs from the approved removal plan.' >&2
    touch changed
    exit 1
fi
GUARD
    chmod 700 -- "$1"
}

review_purge() (
    local dir guard plan summary count action pkg rest info arch version essential important priority status
    local -a picks=("$@")
    local -A protected=()
    local reply
    read -r -p 'README-required package names (space separated, Enter for none): ' reply < /dev/tty || return 1
    local -a names=()
    read -r -a names <<< "$reply"
    for pkg in "${names[@]}"; do
        [[ $pkg =~ ^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?$ ]] &&
            [[ $(dpkg-query -W -f='${db:Status-Status}' "$pkg") == installed ]] ||
            { echo "Cannot verify required package $pkg. Skipping purge."; return 1; }
        protected[${pkg%%:*}]=1
    done
    # Do not remove the shell's administrative tools or encrypted-volume support.
    for pkg in apt dpkg sudo systemd openssh-client cryptsetup cryptsetup-bin cryptsetup-initramfs; do protected[$pkg]=1; done
    dir=$(mktemp -d -- "$BACKUP_DIR/apt-XXXXXXXX") || return 1
    guard=$dir/check-plan
    make_apt_guard "$guard" || return 1
    while :; do
        protect_unit_packages || { echo 'Cannot verify all required service packages. Skipping purge.'; return 1; }
        plan=$(apt-get -s purge -- "${picks[@]}") || { echo 'APT simulation failed.'; return 1; }
        printf '\n%s\n' "$plan"
        summary=$(awk '/^[0-9]+ upgraded, [0-9]+ newly installed, [0-9]+ to remove and [0-9]+ not upgraded\.$/{print $1,$3,$6}' <<< "$plan")
        [[ $summary =~ ^0\ 0\ ([1-9][0-9]*)$ ]] || { echo 'Unverified or mixed APT plan. Skipped.'; return 1; }
        count=${BASH_REMATCH[1]}
        : > "$dir/approved" || return 1
        while read -r action pkg rest; do
            case $action in Inst|Conf|Remv) echo "Unexpected action: $action"; return 1 ;; Purg) ;; *) continue ;; esac
            [[ $pkg =~ ^[a-z0-9][a-z0-9.+-]*(:[a-z0-9-]+)?$ ]] || return 1
            info=$(dpkg-query -W -f='${Architecture}|${Version}|${Essential}|${Protected}|${Priority}|${db:Status-Status}' "$pkg") || return 1
            IFS='|' read -r arch version essential important priority status <<< "$info"
            [[ $arch =~ ^[a-z0-9-]+$ && -n $version && $status == installed ]] || return 1
            if [[ ${protected[${pkg%%:*}]:-} || $essential == yes || $important == yes ||
                  $priority == required || $priority == important ]]; then
                echo "[!] Protected removal: $pkg. Entire plan blocked."; return 1
            fi
            printf '%s:%s %s\n' "${pkg%%:*}" "$arch" "$version" >> "$dir/approved" || return 1
        done <<< "$plan"
        sort -u -o "$dir/approved" "$dir/approved" || return 1
        [[ $(wc -l < "$dir/approved") -eq $count ]] || { echo 'Incomplete removal plan.'; return 1; }
        if [[ -f $dir/rejected ]] && cmp -s "$dir/approved" "$dir/rejected"; then
            echo 'Locked transaction could not be reproduced by simulation. Skipping purge.'; return 1
        fi
        ask 'Approve this complete purge plan?' || { echo 'Purge declined.'; return 0; }
        rm -f -- "$dir/changed" || return 1
        if apt-get -y -o "DPkg::Pre-Install-Pkgs::=$guard" -o "DPkg::Tools::Options::$guard::Version=3" \
                purge -- "${picks[@]}"; then return 0; fi
        [[ -f $dir/changed ]] || { echo 'APT failed. Review its output before retrying.'; return 1; }
        cp -- "$dir/approved" "$dir/rejected" || return 1
        echo 'Plan changed. Recalculating for a new approval.'
    done
)

audit_packages() {
    ask_required_services || return 1
    local package summary
    local -A seen=()
    local result=0
    local -a picks=()
    echo 'Package and filename watchlist matches are review leads. Keep README-authorized software'
    echo 'and anything you still need for a forensics question (for example a tool it asks about).'
    dpkg-query -W > "$BACKUP_DIR/packages-before-$(date +%H%M%S%N).txt" || return 1
    for package in "${MALICIOUS_PACKAGE_CONSTANTS[@]}" "${MALICIOUS_SERVICE_CONSTANTS[@]}"; do
        [[ $package != *'*'* && -z ${seen[$package]:-} ]] || continue
        seen[$package]=1
        [[ $(dpkg-query -W -f='${Status}' "$package" 2>/dev/null) == 'install ok installed' ]] || continue
        summary=$(dpkg-query -W -f='${binary:Summary}' "$package" 2>/dev/null)
        printf '\n[!] Installed: %s - %s\n' "$package" "${summary:-no description}"
        if ask "Include '$package' in the purge simulation?"; then picks+=("$package"); fi
    done
    if (( ${#picks[@]} )); then
        review_purge "${picks[@]}" || { echo "Purge incomplete or blocked."; result=1; }
    else
        echo '[+] No listed packages were selected for removal.'
    fi
    find_loose_tools || return 1
    return "$result"
}

# Tools dropped into home folders or /opt never show up in dpkg.
quarantine_match() {
    local file=$1 parent=${1%/*} info mode uid identity quarantine
    # Untrusted users can swap names in writable ancestors during an interactive prompt.
    while [[ -n $parent ]]; do
        info=$(stat -c '%u %a' -- "$parent") || return 1
        read -r uid mode <<< "$info"
        if [[ -L $parent || ! -d $parent || $uid != 0 ]] || (( 8#$mode & 022 )); then
            printf 'Manual review only (unsafe parent): %q\n' "$file"; return 0
        fi
        parent=${parent%/*}
    done
    [[ -f $file && ! -L $file && $(stat -c %h -- "$file") == 1 ]] || return 0
    identity=$(stat -c '%d:%i:%Z' -- "$file") || return 1
    [[ $(stat -c %d -- "$file") == "$(stat -c %d -- "$BACKUP_DIR")" ]] ||
        { echo 'Separate filesystem: manual review.'; return 0; }
    ask 'Move this exact file to private quarantine?' || return 0
    [[ $(stat -c '%d:%i:%Z' -- "$file") == "$identity" ]] || { echo 'File changed. Skipped.'; return 1; }
    quarantine=$(mktemp -d -- "$BACKUP_DIR/quarantine-XXXXXXXX") || return 1
    printf 'mv -nT -- %q %q\n' "$quarantine/file" "$file" > "$quarantine/restore-command.txt" || return 1
    mv -T -- "$file" "$quarantine/file" || return 1
    printf 'Restore command: mv -nT -- %q %q\n' "$quarantine/file" "$file"
}

find_loose_tools() {
    local file pkg name unit commands path
    local -A required_paths=()
    for unit in "${REQUIRED_SERVICES[@]}"; do
        [[ $unit == *.service ]] || continue
        commands=$(systemctl show -p ExecStart -p ExecStartPre -p ExecStartPost -p ExecReload -p ExecStop -p ExecStopPost --value -- "$unit") || return 1
        while [[ $commands == *'path='* ]]; do
            commands=${commands#*path=}
            path=${commands%%[[:space:];]*}
            [[ $path == /* ]] || { echo 'Cannot verify required service executables.'; return 1; }
            path=$(realpath -m -- "$path") || return 1
            required_paths[$path]=1
        done
    done
    local -a expr=()
    for name in "${MALICIOUS_TOOL_NAMES[@]}"; do expr+=(-o -iname "$name"); done
    echo 'Checking unmanaged filenames against the watchlist. A match alone does not establish malware.'
    while IFS= read -r -d '' file <&3; do
        local code
        path=$(realpath -e -- "$file") || continue
        if [[ ${required_paths[$path]:-} ]]; then printf 'Required service executable: %q\n' "$file"; continue; fi
        if pkg=$(dpkg-query -S -- "$file" 2>&1); then continue; else code=$?; fi
        [[ $code == 1 && $pkg == "dpkg-query: no path found matching pattern "* ]] ||
            { printf 'Package ownership uncertain: %q\n' "$file"; continue; }
        if [[ $file == /usr/* ]]; then
            if pkg=$(dpkg-query -S -- "${file#/usr}" 2>&1); then continue; else code=$?; fi
            [[ $code == 1 && $pkg == "dpkg-query: no path found matching pattern "* ]] || continue
        fi
        printf '\nFilename match: %q\n    %s\n' "$file" "$(stat -c '%A %U:%G %s bytes' -- "$file")"
        quarantine_match "$file"
    done 3< <(find /home /root /opt /tmp /var/tmp /usr/local /usr/bin /usr/sbin /bin /sbin -xdev \
                -type f \( "${expr[@]:1}" \) -print0 2>/dev/null | sort -zu)
}

ssh_ports() {
    local config listeners socket endpoints token previous='' port
    local -a ports=()
    if [[ -x /usr/sbin/sshd ]]; then
        config=$(/usr/sbin/sshd -T) || return 1
        while read -r token port; do
            case $token in port) ports+=("$port") ;; listenaddress) ports+=("${port##*:}") ;; esac
        done <<< "$config"
        listeners=$(ss -ltnpH) || return 1
        while read -r port; do [[ -z $port ]] || ports+=("$port"); done < <(
            awk '/"sshd/ {n=split($4,a,":");print a[n]}' <<< "$listeners")
        socket=$(systemctl show -p LoadState --value -- ssh.socket) || return 1
        case $socket in
            loaded)
                endpoints=$(systemctl show -p Listen --value -- ssh.socket) || return 1
                while read -r token; do
                    if [[ $token == '(Stream)' ]]; then ports+=("${previous##*:}"); fi
                    previous=$token
                done < <(tr -s '[:space:]' '\n' <<< "$endpoints")
                [[ $endpoints == *'(Stream)'* ]] || return 1 ;;
            not-found|masked) ;;
            *) return 1 ;;
        esac
    fi
    if [[ -n ${SSH_CONNECTION:-} ]]; then
        read -r _ _ _ port <<< "$SSH_CONNECTION"; ports+=("$port")
    fi
    (( ${#ports[@]} )) || return 1
    for port in "${ports[@]}"; do valid_ufw_rule "$port/tcp" || return 1; done
    printf '%s\n' "${ports[@]}" | sort -nu
}

valid_ufw_rule() {
    local rule=$1 first last
    [[ $rule =~ ^([1-9][0-9]{0,4})(:([1-9][0-9]{0,4}))?/(tcp|udp)$ ]] || return 1
    first=${BASH_REMATCH[1]} last=${BASH_REMATCH[3]}
    (( first <= 65535 )) && { [[ -z $last ]] || (( first < last && last <= 65535 )); }
}

# Keep cancellation distinct from declining an optional part of the plan.
ufw_choice() {
    local reply
    read -r -p "$1 [y/N, q to cancel]: " reply < /dev/tty || return 1
    case ${reply,,} in
        y|yes) ufw_answer=yes ;;
        ''|n|no) ufw_answer=no ;;
        *) echo '[*] Firewall plan canceled.'; return 1 ;;
    esac
}

configure_ufw() {
    local port extra range min max ftp_file=/etc/vsftpd.conf ufw_answer
    local install=no enable=no step status
    local -a rules=() ports=() completed=()
    if command -v ufw >/dev/null; then
        status=$(ufw status verbose) || { echo '[!] Cannot read UFW status.'; return 1; }
        printf '%s\n' "$status"
    else
        install=yes
    fi
    if [[ -x /usr/sbin/sshd || -n ${SSH_CONNECTION:-} ]]; then
        local ssh_list
        ssh_list=$(ssh_ports) || { echo 'Cannot verify SSH ports. Firewall plan canceled.'; return 1; }
        while IFS= read -r port; do rules+=("$port/tcp"); done <<< "$ssh_list"
    fi
    ufw_choice 'Does the README require a web server on ports 80 and 443?' || return
    [[ $ufw_answer == no ]] || rules+=(80/tcp 443/tcp)
    ufw_choice 'Does the README require FTP?' || return
    if [[ $ufw_answer == yes ]]; then
        port=21; range=''
        if [[ -f $ftp_file ]]; then
            extra=$(awk -F= '$1 == "listen_port" {gsub(/[[:space:]]/, "", $2); print $2; exit}' "$ftp_file")
            [[ -z $extra ]] || port=$extra
            min=$(awk -F= '$1 == "pasv_min_port" {gsub(/[[:space:]]/, "", $2); print $2; exit}' "$ftp_file")
            max=$(awk -F= '$1 == "pasv_max_port" {gsub(/[[:space:]]/, "", $2); print $2; exit}' "$ftp_file")
            [[ -z $min && -z $max ]] || range="$min:$max"
        fi
        read -r -p "FTP passive data range [$range] (example 40000:41000): " extra < /dev/tty || return
        range=${extra:-$range}
        [[ $range == *:* ]] || { echo '[!] A valid passive FTP range is required.'; return 1; }
        rules+=("$port/tcp" "$range/tcp")
    fi
    read -r -p 'Other required ports (example 53/udp 8080/tcp), or Enter to skip: ' extra < /dev/tty || return
    read -r -a ports <<< "$extra"
    rules+=("${ports[@]}")
    for port in "${rules[@]}"; do
        valid_ufw_rule "$port" || { echo "Invalid port or range: $port. Firewall plan canceled."; return 1; }
    done
    ufw_choice 'Enable UFW as part of this plan?' || return
    enable=$ufw_answer
    echo 'Proposed UFW changes (existing rules are retained):'
    echo "  Install UFW package: $install"
    for port in "${rules[@]}"; do echo "  Allow inbound $port"; done
    echo '  Defaults: deny incoming, allow outgoing. Logging: low.'
    if [[ $enable == yes ]]; then echo '  Enable UFW now and at boot.'
    else echo '  Keep current UFW enablement.'; fi
    ask 'Apply this entire firewall plan?' || { echo '[*] Firewall plan declined.'; return 0; }

    # Track completed commands. A failing command can itself partially apply.
    local -a steps=()
    [[ $install == no ]] || steps+=('install')
    steps+=(backup)
    for port in "${rules[@]}"; do steps+=("allow $port"); done
    steps+=('default deny incoming' 'default allow outgoing' 'logging low')
    [[ $enable == no ]] || steps+=('--force enable')
    for step in "${steps[@]}"; do
        case $step in
            install) apt-get install ufw ;;
            backup) backup /etc/ufw && backup /etc/default/ufw ;;
            *) read -r -a ports <<< "$step"; ufw "${ports[@]}" ;;
        esac || {
            echo "[!] Failed step: $step (may have partially applied). Stopping."
            printf '    Completed: %s\n' "${completed[@]:-none}"
            if command -v ufw >/dev/null; then ufw status verbose; ufw show added; fi
            return 1
        }
        completed+=("$step")
    done
    ufw show added || { echo "[!] Cannot verify saved UFW rules."; return 1; }
    ufw status verbose || { echo "[!] Cannot verify UFW status."; return 1; }
}

configure_ssh() {
    local file pair key value save i failed=no
    local main=/etc/ssh/sshd_config
    local -a files=("$main" /etc/ssh/sshd_config.d/*.conf) copies=()
    local -a settings=('PermitRootLogin no' 'PermitEmptyPasswords no' 'UsePAM yes'
        'StrictModes yes' 'IgnoreRhosts yes' 'HostbasedAuthentication no'
        'PermitUserEnvironment no' 'MaxAuthTries 3' 'LoginGraceTime 60' 'LogLevel VERBOSE')
    [[ -x /usr/sbin/sshd && -f $main ]] || { echo 'OpenSSH server is missing.'; return; }
    echo 'SSH preset: block direct root/empty-password logins, require PAM, and limit authentication attempts.'
    echo 'This also rewrites matching directives inside Match blocks. Confirm another administrator can log in.'
    ask 'Apply the basic SSH settings?' || return
    if ssh_session && [[ -z $MAIN_USER || $MAIN_USER == root ]]; then
        echo 'Direct root SSH session. Verify a non-root administrator login and apply from that session or the console.'
        return 1
    fi
    safe_config "${files[@]}" || return 1
    if grep -hiE '^[[:blank:]]*Include[[:blank:]]' -- "${files[@]}" | grep -viqE '^[[:blank:]]*Include[[:blank:]]+/etc/ssh/sshd_config\.d/\*\.conf[[:blank:]]*$'; then
        echo '[!] sshd_config includes other files that this option does not review or back up. Review them manually.'
        return 1
    fi
    local prior start=no
    prior=$(systemctl is-active -- ssh)
    case $prior in
        active) ;;
        inactive) if ask 'SSH is stopped. Start it as required by the README?'; then start=yes; fi ;;
        *) echo "Cannot verify SSH running state: $prior"; return 1 ;;
    esac
    /usr/sbin/sshd -t || { echo 'Fix the existing SSH configuration first.'; return 1; }
    # This small module handles the main file and the usual Mint .conf snippets.
    for file in "${files[@]}"; do backup "$file" || return; copies+=("$SAVED"); done
    save="$BACKUP_DIR/ssh-main-new-$(date +%H%M%S%N)"
    { echo '# BEGIN ROUND1 SSH'
      printf '%s\n' "${settings[@]}"
      echo '# END ROUND1 SSH'
      sed '/^# BEGIN ROUND1 SSH$/,/^# END ROUND1 SSH$/d' "$main"
    } > "$save" || return
    replace_contents "$save" "$main" || failed=yes
    for file in "${files[@]}"; do
        for pair in "${settings[@]}"; do
            read -r key value <<< "$pair"
            # Replace existing overrides, including those within Match blocks.
            sed -i -E "s"$'\001'"^([[:blank:]]*)$key([[:blank:]]*=[[:blank:]]*|[[:blank:]]+).*"$'\001'"\\1$key $value"$'\001'"I" "$file" || failed=yes
        done
        chown root:root "$file" && chmod 600 "$file" || failed=yes
    done
    if [[ $failed == no ]] && /usr/sbin/sshd -t; then
        if [[ $prior == active ]]; then
            systemctl reload ssh || failed=yes
        elif [[ $start == yes ]]; then
            systemctl start ssh || failed=yes
        fi
    else
        failed=yes
    fi
    if [[ $failed == yes ]]; then
        local restored=yes
        for i in "${!files[@]}"; do restore_config "${copies[i]}" "${files[i]}" || restored=no; done
        if [[ $restored == yes ]] && /usr/sbin/sshd -t; then
            if [[ $prior == active ]]; then systemctl reload ssh || restored=no
            elif [[ $(systemctl is-active -- ssh) == active ]]; then systemctl stop ssh || restored=no; fi
        else restored=no; fi
        echo "[!] SSH change failed. Rollback completed: $restored. Check a fresh login."
        return 1
    else
        echo '[+] SSH configuration accepted. Check a NEW authorized SSH login before closing this window.'
        /usr/sbin/sshd -T | grep -E '^(permitrootlogin|permitemptypasswords|passwordauthentication|usepam|maxauthtries) '
    fi
}

configure_apache() {
    local file=/etc/apache2/conf-available/security.conf old enabled=no failed=no
    [[ -f $file ]] && command -v apache2ctl >/dev/null || { echo 'Apache2 security.conf is missing.'; return; }
    ask 'Set Apache FileETag None, ServerTokens Prod and ServerSignature Off?' || return
    backup "$file" || return
    old=$SAVED
    [[ ! -e /etc/apache2/conf-enabled/security.conf ]] || enabled=yes
    set_value "$file" FileETag None && set_value "$file" ServerTokens Prod &&
        set_value "$file" ServerSignature Off && a2enconf security && apache2ctl configtest || failed=yes
    if [[ $failed == no ]] && systemctl is-active --quiet apache2; then systemctl reload apache2 || failed=yes; fi
    if [[ $failed == yes ]]; then
        restore_config "$old" "$file" || return 1
        [[ $enabled == yes ]] || a2disconf security || return 1
        if systemctl is-active --quiet apache2; then apache2ctl configtest && systemctl reload apache2; fi
        echo '[!] Apache change failed. Check its configuration and service state.'; return 1
    else
        echo '[+] Apache security.conf updated. If Apache is stopped, this did not start it.'
    fi
}

# Read only numeric aging fields. Never capture a hash or parse chage's date labels.
aging_fields() {
    safe_config /etc/shadow || return 1
    awk -F: -v name="$1" '
        $1 == name {
            if (++n != 1 || NF != 9) exit 1
            for (i=3; i<=8; i++) {
                if ($i == "" || $i == "-1") value=-1
                else if ($i ~ /^[0-9]+$/ && length($i) <= 10) value=$i+0
                else exit 1
                printf "%.0f%s", value, (i == 8 ? "\n" : ":")
            }
        }
        END {if (n != 1) exit 1}' /etc/shadow
}

apply_aging_change() {
    local user=$1 before=$2 expected=$3 today=$4 actual current_day
    shift 4
    if ! actual=$(aging_fields "$user") || ! current_day=$(date -u +%F) ||
       [[ $actual != "$before" || $current_day != "$today" ]]; then
        echo "[!] Aging data or UTC day changed or unavailable. Review $user again."
        return 1
    fi
    if [[ $1 == -E && $2 != -1 ]] && { ! current_day=$(date +%F) || [[ ! $2 > $current_day ]]; }; then
        echo '[!] Cannot confirm a future local date. Account expiration unchanged.'
        return 1
    fi
    chage "$@" "$user" || { echo "[!] chage failed for $user. Check actual settings before retrying."; return 1; }
    echo "[*] Resulting settings for $user:"
    if ! chage -l "$user" || ! actual=$(aging_fields "$user") || [[ $actual != "$expected" ]]; then
        echo "[!] Change may have applied but verification failed for $user. Review the shadow backup."
        return 1
    fi
}

password_ages() {
    local user users expiry normalized fields last min max warn inactive account today local_day
    local projected risk expected seconds target description day
    echo 'Password age and account expiration are separate. Account expiration disables the whole account.'
    echo 'A 90-day password age is measured from the last password change; old passwords may expire immediately.'
    select_admin || { echo 'Administrator identity unverified. Review canceled.'; return 1; }
    backup /etc/shadow || return
    users=$(human_users) || { echo '[!] Cannot enumerate local accounts.'; return 1; }
    while IFS= read -r user; do
        [[ $user =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ ]] || continue
        ask "Review password ages and account expiration for '$user'?" || continue
        echo "[*] Current settings for $user:"
        chage -l "$user" || return 1
        fields=$(aging_fields "$user") || { echo "[!] Cannot verify local aging data for $user. Stopping."; return 1; }
        IFS=: read -r last min max warn inactive account <<< "$fields"
        normalized=$(date -u '+%F %s') || return 1
        read -r today seconds <<< "$normalized"
        day=$((seconds / 86400))
        if (( last > 0 && max >= 0 && last + max < day )); then
            echo '[!] The current password expiration date has already passed.'
        fi
        echo '[*] Password aging only. Proposed minimum 1 day, maximum 90 days, warning 7 days.'
        risk=no
        if [[ $last == -1 ]]; then
            echo '[*] No last change recorded. Aging is disabled and there is no projected password date.'
        elif [[ $last == 0 ]]; then
            echo '[!] Password change already required at next login. No calendar projection.'
            risk=yes
        elif (( last > day )); then
            echo '[!] Last password change is in the future. Check the clock. Keeping the aging policy.'
            risk=unknown
        elif projected=$(date -u -d "@$(( (last + 90) * 86400 ))" +%F) &&
             [[ $projected =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
            echo "[*] Projected PASSWORD expiration (UTC): $projected. Do not enter this as an account date."
            [[ $projected > $today ]] || risk=yes
        else
            echo '[!] Cannot project password expiration. Keeping the current aging policy.'
            risk=unknown
        fi
        if [[ $min:$max:$warn == 1:90:7 ]]; then
            echo '[*] Password aging already matches.'
        elif [[ $risk != unknown && $last != -1 ]] && ask 'Set minimum 1 day, maximum 90 days and warning 7 days?'; then
            if [[ $risk == yes ]]; then
                echo '[!] This password may expire immediately or already require a change. Inactivity rules can block login.'
            fi
            if [[ $risk == no ]] || ask "Apply password aging to '$user' despite the immediate access risk?"; then
                expected="$last:1:90:7:$inactive:$account"
                apply_aging_change "$user" "$fields" "$expected" "$today" -m 1 -M 90 -W 7 || return 1
                fields=$expected
                echo "[+] Password aging verified for $user. Canceling account expiration will keep this change."
            else
                echo '[*] Password aging unchanged.'
            fi
        fi
        if [[ $user == "$MAIN_USER" ]]; then echo "[*] Account expiration is not changed for the protected administrator $user."; continue; fi
        ask "Change whole-account expiration for '$user'? This can disable access to the account." ||
            { echo '[*] Account expiration unchanged.'; continue; }
        IFS= read -r -p 'Whole account expires on YYYY-MM-DD (UTC), "never", or Enter to keep: ' expiry < /dev/tty ||
            { echo '[*] No input. Account expiration unchanged.'; return 1; }
        case $expiry in
            '') echo '[*] Account expiration unchanged.'; continue ;;
            never) target=-1; expiry=-1; description='remove whole-account expiration (never)' ;;
            *)
                if ! [[ $expiry =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] ||
                   ! normalized=$(date -u -d "$expiry" '+%F %s' 2>/dev/null) ||
                   ! local_day=$(date +%F) ||
                   [[ ${normalized% *} != "$expiry" || ! $expiry > $today || ! $expiry > $local_day ]]; then
                    echo '[!] Use a valid date after today in both UTC and local time. Account expiration unchanged.'
                    continue
                fi
                seconds=${normalized##* }
                target=$((seconds / 86400))
                description="disable the whole account on $expiry (UTC)" ;;
        esac
        [[ $account != "$target" ]] || { echo '[*] Account expiration already matches.'; continue; }
        ask "Confirm for '$user' — $description?" || { echo '[*] Account expiration unchanged.'; continue; }
        apply_aging_change "$user" "$fields" "${fields%:*}:$target" "$today" -E "$expiry" || return 1
        echo "[+] Whole-account expiration verified for $user."
    done <<< "$users"
}

configure_login_defs() {
    local file=/etc/login.defs
    echo 'New-account password defaults: age 1/90 days, warning 7 days. Login UMASK: 027.'
    echo 'Use menu option 7 to change existing users.'
    ask 'Apply these login.defs defaults?' || return
    backup "$file" || return
    local prior=$SAVED
    set_value "$file" PASS_MIN_DAYS 1 && set_value "$file" PASS_MAX_DAYS 90 &&
        set_value "$file" PASS_WARN_AGE 7 && set_value "$file" UMASK 027 && { echo '[+] login.defs updated.'; return 0; }
    restore_config "$prior" "$file" || echo '[!] login.defs rollback failed.'
    return 1
}

strip_nullok() {
    local file=/etc/pam.d/common-auth
    sed -i -E '/^[[:blank:]]*auth[[:blank:]].*pam_unix\.so/ {
        :again
        s/[[:blank:]]+nullok(_secure)?([[:blank:]]|$)/\2/
        t again
    }' "$file"
}

remove_nullok() {
    ask 'Remove nullok / nullok_secure from active pam_unix authentication lines?' || return
    backup /etc/pam.d/common-auth || return
    strip_nullok && echo '[+] Blank-password PAM options removed.'
}

# Based on Vanguard's operating-system parameters. Left out on purpose: panic/OOM reboots,
# conntrack sizing, swappiness and IPv6 router-advertisement changes, which can break a VM.
SYSCTL_SETTINGS=(
    # Filesystem:
    fs.protected_hardlinks=1 fs.protected_symlinks=1 fs.protected_fifos=2
    fs.protected_regular=2 fs.suid_dumpable=0
    # Kernel:
    kernel.randomize_va_space=2 kernel.kptr_restrict=2 kernel.dmesg_restrict=1
    kernel.yama.ptrace_scope=2 kernel.sysrq=0 kernel.unprivileged_bpf_disabled=2
    kernel.perf_event_paranoid=3 kernel.core_uses_pid=1 net.core.bpf_jit_harden=2
    dev.tty.ldisc_autoload=0 vm.unprivileged_userfaultfd=0
    # IPv4:
    net.ipv4.tcp_syncookies=1 net.ipv4.tcp_rfc1337=1 net.ipv4.tcp_synack_retries=2
    net.ipv4.ip_forward=0
    net.ipv4.conf.all.accept_source_route=0 net.ipv4.conf.default.accept_source_route=0
    net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.default.accept_redirects=0
    net.ipv4.conf.all.secure_redirects=0 net.ipv4.conf.default.secure_redirects=0
    net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0
    net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1
    net.ipv4.conf.all.log_martians=1 net.ipv4.conf.default.log_martians=1
    net.ipv4.icmp_echo_ignore_broadcasts=1 net.ipv4.icmp_ignore_bogus_error_responses=1
    # IPv6:
    net.ipv6.conf.all.accept_redirects=0 net.ipv6.conf.default.accept_redirects=0
    net.ipv6.conf.all.accept_source_route=0 net.ipv6.conf.default.accept_source_route=0
    net.ipv6.conf.all.forwarding=0
)

apply_sysctl_setting() {
    local file=$1 key=$2 value=$3 old tmp observed
    # Never change the one-way module-loading switch, even if added to the preset.
    [[ $key != kernel.modules_disabled ]] || { echo "[*] Protected setting: $key"; return 1; }
    old=$(sysctl -n "$key") || { echo "[!] Cannot read $key. Skipped."; return 1; }
    if ! sysctl -w "$key=$value" || [[ $(sysctl -n "$key") != "$value" ]]; then
        observed=$(sysctl -n "$key") || observed='<unreadable>'
        if [[ $observed != "$old" ]]; then
            sysctl -w "$key=$old" && [[ $(sysctl -n "$key") == "$old" ]] ||
                echo "[!] Live rollback failed for $key. Verify manually."
        fi
        return 1
    fi
    # Stage beside the destination so a failed save cannot truncate the old file.
    if tmp=$(mktemp -- "$file.XXXXXXXX") &&
       { if [[ -e $file ]]; then cp --preserve=all -- "$file" "$tmp"; else chmod 644 -- "$tmp"; fi; } &&
       set_value "$tmp" "$key" "$value" ' = ' &&
       mv -fT -- "$tmp" "$file"; then
        return 0
    fi
    [[ -z $tmp ]] || rm -f -- "$tmp"
    echo "[!] Could not save $key. Restoring live value $old."
    sysctl -w "$key=$old" || echo "[!] Rollback command failed for $key."
    observed=$(sysctl -n "$key") || observed='<unreadable>'
    [[ $observed == "$old" ]] || echo "[!] Live discrepancy: $key is $observed, expected $old."
    return 1
}

sysctl_hardening() {
    local pair key value file=/etc/sysctl.d/99-zz-round1.conf limits=/etc/security/limits.d/90-round1.conf failed=()
    echo 'Kernel/network hardening: SYN cookies, no IP forwarding or redirects, ASLR, ptrace and'
    echo 'pointer restrictions, protected links, no core dumps. Say no to ip_forward=0 if this VM is a router.'
    ask 'Apply these kernel settings now and in /etc/sysctl.d/99-zz-round1.conf?' || return
    safe_config "$file" "$limits" || return 1
    [[ ! -e $file ]] || backup "$file" || return
    for pair in "${SYSCTL_SETTINGS[@]}"; do
        key=${pair%%=*} value=${pair#*=}
        [[ -e /proc/sys/${key//.//} ]] || { echo "[*] Not supported by this kernel: $key"; continue; }
        apply_sysctl_setting "$file" "$key" "$value" || failed+=("$key")
    done
    if ask 'Also disable IPv6 completely? (Say no unless the README or network does not use it.)'; then
        for key in net.ipv6.conf.all.disable_ipv6 net.ipv6.conf.default.disable_ipv6; do
            apply_sysctl_setting "$file" "$key" 1 || failed+=("$key")
        done
    fi
    # Files read later can override sysctl.conf, and planted values often hide there.
    echo '[*] Settings in /etc/sysctl.d that disagree with these values:'
    for pair in "${SYSCTL_SETTINGS[@]}"; do
        key=${pair%%=*} value=${pair#*=}
        grep -HnE "^[[:blank:]]*${key//./\\.}[[:blank:]]*=" /etc/sysctl.d/*.conf /run/sysctl.d/*.conf </dev/null 2>/dev/null |
            grep -vE "=[[:blank:]]*${value}[[:blank:]]*$" | sed 's/^/  /'
    done
    [[ ! -f $limits ]] || backup "$limits" || return 1
    printf '* hard core 0\n* soft core 0\n' > "$limits" && chmod 644 "$limits" || return 1
    if (( ${#failed[@]} )); then echo "[!] Could not apply: ${failed[*]}. Earlier successful settings remain live and saved."; return 1; else echo '[+] Kernel settings applied.'; fi
}

find_media() {
    local file identity
    echo 'Searching /home for OGG, MP4 and MP3 files. Check forensics before deleting evidence.'
    while IFS= read -r -d '' file; do
        identity=$(stat -c '%d:%i' -- "$file") || continue
        printf '\nFound: %q\n' "$file"
        ask 'Would you like to back up and delete this file?' || continue
        /usr/bin/python3 -I - "$file" "$identity" "$BACKUP_DIR" <<'MEDIA' || echo '[!] This file was not moved.'
import os, stat, sys, tempfile

path, identity, backup = sys.argv[1:]
parts = path.split('/')
assert parts[0:2] == ['', 'home'] and not any(p in ('', '.', '..') for p in parts[2:])
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
fd = os.open('/', flags)
try:
    for part in parts[1:-1]:
        child = os.open(part, flags, dir_fd=fd)
        os.close(fd)
        fd = child
    def matches(st):
        return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                and f'{st.st_dev}:{st.st_ino}' == identity)
    st = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
    if not matches(st) or st.st_dev != os.stat(backup).st_dev:
        sys.exit('Changed, multiply linked or separate filesystem. Review manually.')
    dest = tempfile.mkdtemp(prefix='media-', dir=backup)
    with open(dest + '/original-path', 'xb') as f:
        f.write(os.fsencode(path))
    saved = dest + '/file'
    os.rename(parts[-1], saved, src_dir_fd=fd)
    if not matches(os.lstat(saved)):
        sys.exit('Entry changed during rename. Inspect captured entry in ' + dest)
    print('Backed up to', saved, 'from', repr(path))
finally:
    os.close(fd)
MEDIA
    done < <(find /home -type f \( -iname '*.ogg' -o -iname '*.mp4' -o -iname '*.mp3' \) -print0)
}

update_packages() {
    ask 'Run apt-get update, then apt-get upgrade?' || return
    echo 'Review the APT prompts. For config-file replacements, N normally keeps your current configuration.'
    apt-get -o APT::Update::Error-Mode=any update && apt-get upgrade
}

# PAM manages login/password rules. Keep its files and bookkeeping together.
snapshot_pam() {
    backup /etc/pam.d || return
    PAM_SAVE=$SAVED
    PAM_STATE=''
    if [[ -d /var/lib/pam ]]; then backup /var/lib/pam || return; PAM_STATE=$SAVED; fi
}

restore_pam() {
    cp -a -- "$PAM_SAVE/." /etc/pam.d/ || return
    if [[ -n $PAM_STATE ]]; then cp -a -- "$PAM_STATE/." /var/lib/pam/ || return; fi
    if ! diff -qr --no-dereference -- "$PAM_SAVE" /etc/pam.d ||
       { [[ -n $PAM_STATE ]] && ! diff -qr --no-dereference -- "$PAM_STATE" /var/lib/pam; }; then
        echo '[!] PAM directories differ from their snapshots. Review added files before logging out.'
        return 1
    fi
    echo '[!] Previous PAM files were copied back. Keep this terminal open and check a new login.'
}

pam_policy() (
    local fn=$1 path idx
    shift
    local -a paths=("$@") saves=()
    safe_config "${paths[@]}" /etc/pam.d/common-* || return 1
    snapshot_pam || return 1
    for path in "${paths[@]}"; do
        if [[ -e $path ]]; then backup "$path" || return 1; saves+=("$SAVED")
        else saves+=(""); fi
    done
    "$fn" && return 0
    echo '[!] PAM change failed. Restoring stack and policy files.'
    restore_pam || { echo '[!] PAM stack rollback failed. Profiles and policy files were left as they are; restore from the backups listed above.'; return 1; }
    for idx in "${!paths[@]}"; do restore_config "${saves[idx]}" "${paths[idx]}" || echo '[!] Check PAM backup.'; done
    echo '[!] Check a fresh login. Package installations may remain.'
    return 1
)
password_strength() {
    echo 'Require 12+ characters for new passwords. Keep this administrator terminal open.'
    ask 'Configure password strength? (Installs libpam-pwquality if needed.)' || return
    pam_policy write_password_strength /etc/security/pwquality.conf
}

write_password_strength() {
    local file=/etc/pam.d/common-password config=/etc/security/pwquality.conf key
    if [[ $(dpkg-query -W -f='${Status}' libpam-pwquality 2>/dev/null) != 'install ok installed' ]]; then
        apt-get install libpam-pwquality || return 1
    fi
    if [[ ! -f /usr/share/pam-configs/pwquality ]]; then echo '[!] Password quality profile is missing.'; return 1; fi
    # Let the PAM tool calculate module ordering; never force over custom stacks.
    DEBIAN_FRONTEND=noninteractive pam-auth-update --enable pwquality || return 1
    if ! awk '
        /^[ \t]*password[ \t]/ && /pam_pwquality\.so/ {count++; quality=NR; ok=($2=="requisite" || $2=="required")}
        /^[ \t]*password[ \t]/ && /pam_unix\.so/ {unix=NR; token=($0 ~ /[ \t]use_authtok([ \t]|$)/)}
        END {exit !(count==1 && ok && quality<unix && token)}' "$file"; then
        echo '[!] A custom password stack needs your captain. Password policy activation was not confirmed.'
        return 1
    fi
    [[ -f $config ]] || touch "$config" || return 1
    # Preserve a stricter existing minimum and negative credit requirements.
    local minimum=12 current
    current=$(awk -F= '/^[ \t]*minlen[ \t]*=/ {gsub(/[ \t]/,"",$2); sub(/#.*/,"",$2); print $2; exit}' "$config")
    if [[ $current =~ ^[0-9]{1,3}$ ]] && (( 10#$current > minimum )); then minimum=$((10#$current)); fi
    while IFS= read -r current; do
        if [[ $current =~ ^[0-9]{1,3}$ ]] && (( 10#$current > minimum )); then minimum=$((10#$current)); fi
    done < <(awk '/^[ \t]*password[ \t]/ && /pam_pwquality\.so/ {for(i=1;i<=NF;i++) if($i ~ /^minlen=/) {split($i,a,"=");print a[2]}}' "$file")
    set_value "$config" minlen "$minimum" ' = ' && set_value "$config" enforcing 1 ' = ' || return
    for key in dcredit ucredit lcredit ocredit; do
        current=$(awk -F= -v key="$key" '$1 ~ "^[[:blank:]]*"key"[[:blank:]]*$" {gsub(/[ \t]/,"",$2);sub(/#.*/,"",$2);print $2;exit}' "$config")
        if [[ $current =~ ^\+?[0-9]+$ ]]; then set_value "$config" "$key" 0 ' = ' || return; fi
    done
    if awk -v minimum="$minimum" '
        /^[ \t]*password[ \t]/ && /pam_pwquality\.so/ {
            at=index($0,"pam_pwquality.so")+length("pam_pwquality.so")
            line=substr($0,1,at-1)
            n=split(substr($0,at),opts,/[ \t]+/)
            for(i=1;i<=n;i++) {
                option=opts[i]
                if(option=="" || option ~ /^(minlen|retry|enforcing)=/ || option=="enforce_for_root") continue
                if(option ~ /^[dulo]credit=\+?[0-9]+$/) {split(option,a,"=");option=a[1]"=0"}
                line=line " " option
            }
            print line " retry=3 minlen="minimum" enforcing=1 enforce_for_root";next
        }
        {print}' "$file" > "$BACKUP_DIR/password-new" && replace_contents "$BACKUP_DIR/password-new" "$file" && strip_nullok; then
        echo "[+] Minimum $minimum characters configured for new passwords; existing passwords were not reset."
    else
        return 1
    fi
}

account_lockout() {
    local file=/etc/pam.d/common-auth config=/etc/security/faillock.conf
    local -a profiles=(round1-lockout-before round1-lockout-fail round1-lockout-success)
    echo 'Five failed logins within 15 minutes will temporarily block an account for 15 minutes.'
    echo 'Keep this administrator terminal open until you have checked another login.'
    ask 'Configure temporary account lockout?' || return
    if [[ -z $(find /usr/lib /lib -name pam_faillock.so -type f -print -quit 2>/dev/null) ]]; then
        echo '[!] pam_faillock is missing. Ask your captain to check libpam-modules.'; return
    fi
    pam_policy write_lockout "$config" /usr/share/pam-configs/round1-lockout-{before,fail,success}
}
write_lockout() {
    if grep -Eq '^[[:blank:]]*auth[[:blank:]].*pam_faillock\.so' "$file"; then
        if ! grep -Eq '^[[:blank:]]*auth[[:blank:]].*pam_faillock\.so.*authfail' "$file" ||
           ! grep -Eq '^[[:blank:]]*auth[[:blank:]].*pam_faillock\.so.*preauth' "$file" ||
           ! { grep -Eq '^[[:blank:]]*auth[[:blank:]].*pam_faillock\.so.*authsucc' "$file" ||
               grep -Eq '^[[:blank:]]*account[[:blank:]].*pam_faillock\.so' /etc/pam.d/common-account; }; then
            echo '[!] An incomplete/custom lockout stack needs your captain. Nothing was changed.'; return 1
        fi
    fi
    if grep -Eq '^[[:blank:]]*(auth|account)[[:blank:]].*pam_faillock\.so.*[[:blank:]]conf=' "$file" /etc/pam.d/common-account; then
        echo '[!] A separate lockout configuration is in use. Ask your captain to review it.'; return 1
    fi
    [[ -f $config ]] || touch "$config" || return 1
    set_value "$config" deny 5 ' = ' && set_value "$config" fail_interval 900 ' = ' &&
        set_value "$config" unlock_time 900 ' = ' || return
    if ! grep -Eq '^[[:blank:]]*auth[[:blank:]].*pam_faillock\.so' "$file"; then
        cat > /usr/share/pam-configs/round1-lockout-before <<'PAM' || return 1
Name: Round1 temporary lockout check
Default: no
Priority: 1024
Auth-Type: Primary
Auth:
        requisite pam_faillock.so preauth silent
PAM
        cat > /usr/share/pam-configs/round1-lockout-fail <<'PAM' || return 1
Name: Round1 count failed logins
Default: no
Priority: 0
Auth-Type: Primary
Auth:
        [default=die] pam_faillock.so authfail
PAM
        cat > /usr/share/pam-configs/round1-lockout-success <<'PAM' || return 1
Name: Round1 clear failures after login
Default: no
Priority: 0
Auth-Type: Additional
Auth:
        required pam_faillock.so authsucc
PAM
        if ! DEBIAN_FRONTEND=noninteractive pam-auth-update --enable "${profiles[@]}"; then
            return 1
        fi
    fi
    if ! grep -Eq '^[[:blank:]]*auth[[:blank:]].*pam_faillock\.so.*authfail' "$file" ||
       ! grep -Eq '^[[:blank:]]*auth[[:blank:]].*pam_faillock\.so.*preauth' "$file" ||
       ! { grep -Eq '^[[:blank:]]*auth[[:blank:]].*pam_faillock\.so.*authsucc' "$file" ||
           grep -Eq '^[[:blank:]]*account[[:blank:]].*pam_faillock\.so' /etc/pam.d/common-account; }; then
        echo '[!] Lockout activation was not confirmed. A custom PAM stack needs review.'
        return 1
    fi
    # Existing inline options override faillock.conf, so align those limits too.
    for file in /etc/pam.d/common-auth /etc/pam.d/common-account; do
        sed -i -E '/^[[:blank:]]*(auth|account)[[:blank:]].*pam_faillock\.so/ {
            s/(^|[[:blank:]])deny=[0-9]+/\1deny=5/g
            s/(^|[[:blank:]])fail_interval=[0-9]+/\1fail_interval=900/g
            s/(^|[[:blank:]])unlock_time=[0-9]+/\1unlock_time=900/g
        }' "$file" || return 1
    done
    strip_nullok || return 1
    echo '[+] Temporary lockout configured. Check a fresh successful login before closing this terminal.'
}

blank_passwords() {
    local user found=no
    backup /etc/shadow || return
    while IFS= read -r user; do
        found=yes
        [[ $user =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ ]] || continue
        printf '\n[!] Empty password: %s\n' "$user"
        if [[ $user == root ]]; then
            if ask 'Lock the root PASSWORD and continue administering through your normal sudo account?'; then
                select_admin && check_sudo_access && passwd -l root || return 1
            fi
        elif ask "Set a password for '$user'?"; then
            passwd "$user" < /dev/tty || return 1
        fi
    done < <(awk -F: '$2=="" {print $1}' /etc/shadow)
    [[ $found == yes ]] || echo '[+] No empty local password fields were found.'
}

manage_groups() {
    local group names user
    local -a members=()
    read -r -p 'Group name from the README (Enter to cancel): ' group || return
    [[ -n $group ]] || return
    [[ $group =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ ]] || { echo 'Invalid group name.'; return; }
    case $group in root|sudo|admin) echo 'Use user auditing (option 1) to review administrators.'; return ;; esac
    select_admin && check_sudo_access || { echo 'Cannot verify the protected administrator. Review groups manually.'; return 1; }
    backup /etc/group && backup /etc/gshadow || return
    if ! getent group "$group" >/dev/null; then
        ask "Create group '$group'?" || return
        groupadd "$group" || return
    fi
    getent group "$group"
    read -r -p 'Usernames to ADD, separated by spaces (Enter to skip): ' names || return
    read -r -a members <<< "$names"
    for user in "${members[@]}"; do
        if [[ $user =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ ]] && getent passwd "$user" >/dev/null; then
            gpasswd -a "$user" "$group"
        else echo "Unknown/invalid username: $user"; fi
    done
    while IFS= read -r user; do
        [[ -n $user ]] || continue
        if ask "Remove '$user' from group '$group'?"; then
            gpasswd -d "$user" "$group" || continue
            if [[ $user == "$MAIN_USER" ]] && ! check_sudo_access; then
                echo "[!] $user would lose root access. Restoring membership in $group."
                gpasswd -a "$user" "$group" && check_sudo_access || echo '[!] Restore failed. Check sudo from another terminal now.'
            fi
        fi
    done < <(getent group "$group" | cut -d: -f4 | tr ',' '\n')
    echo '[+] Current group:'
    getent group "$group"
}

# The permission journal contains metadata only. Open every ancestor relative to
# an already checked directory and apply changes to the verified descriptor.
secure_permissions() {
    /usr/bin/python3 -I - "$BACKUP_DIR" <<'PYTHON'
import contextlib
import glob
import grp
import json
import os
import pwd
import stat
import subprocess
import sys
import tempfile

backup_dir = sys.argv[1]
terminal = open('/dev/tty')
def approve(message):
    print(message + ' [y/N] ', end='', flush=True)
    return terminal.readline().strip().lower() in ('y', 'yes')

@contextlib.contextmanager
def checked(path, directory=False):
    parts = path.split('/')
    if parts[0] or any(p in ('', '.', '..') for p in parts[1:]):
        raise ValueError('noncanonical path')
    flags = os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open('/', flags | os.O_DIRECTORY)
    try:
        for index, part in enumerate(parts[1:], 2):
            parent = os.fstat(fd)
            if parent.st_uid or parent.st_mode & 0o022:
                raise ValueError('unsafe parent')
            final = index == len(parts)
            if final:
                st = os.stat(part, dir_fd=fd, follow_symlinks=False)
                if not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)):
                    raise ValueError('unexpected type or symlink')
            child = os.open(part, flags | (os.O_DIRECTORY if directory or not final else 0), dir_fd=fd)
            os.close(fd)
            fd = child
        current = os.fstat(fd)
        if not directory and (not stat.S_ISREG(current.st_mode) or current.st_nlink != 1):
            raise ValueError('unexpected link count or file type')
        if {'system.posix_acl_access', 'system.posix_acl_default', 'security.capability'} & set(os.listxattr(fd)):
            raise ValueError('ACL or file capability needs manual review')
        yield fd
    finally:
        os.close(fd)

def metadata(fd):
    st = os.fstat(fd)
    return [st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)]

def describe(values):
    return '%d:%d %04o' % tuple(values)

def change(record, source, dest, partial=False, touched=None):
    path = record['path']
    with checked(path, record['directory']) as fd:
        st = os.fstat(fd)
        if [st.st_dev, st.st_ino] != record['identity']:
            raise ValueError('file replaced since preview')
        current = metadata(fd)
        if current == record[dest]:
            return
        if current != record[source] and not partial:
            raise ValueError('metadata changed since preview')
        user, group, mode = record[dest]
        if touched is not None:
            touched.append(record)
        if current[:2] != [user, group]:
            os.fchown(fd, user, group)
        os.fchmod(fd, mode)
        if metadata(fd) != record[dest]:
            raise ValueError('metadata verification failed')

def validate(group):
    command = {'Sudo': ['visudo', '-c'], 'SSH server': ['sshd', '-t']}.get(group)
    if command:
        subprocess.run(command, check=True)

errors = (OSError, ValueError, subprocess.CalledProcessError)
def apply(group, records, restoring=False):
    source, dest = ('after', 'before') if restoring else ('before', 'after')
    touched = []
    try:
        for item in records:
            change(item, source, dest, touched=touched)
        validate(group)
        print('Verified', group)
        return True
    except errors as exc:
        print('Change failed:', exc)
        for item in reversed(touched):
            try:
                change(item, dest, source, partial=True)
                print('Restored and verified:', repr(item['path']))
            except errors as err:
                print('ROLLBACK FAILED:', repr(item['path']), err)
        try:
            validate(group)
        except errors as err:
            print('Configuration validation after rollback failed:', err)
        return False

unsuccessful = []

def review(group, specs):
    records = []
    print('\n' + group + ' (numeric owner:group and mode)')
    for path, uid, gid, limit, directory in specs:
        try:
            with checked(path, directory) as fd:
                old = metadata(fd)
                # Honor a packaged service's expected owner/group override.
                override = subprocess.run(['dpkg-statoverride', '--list', path],
                                          capture_output=True, text=True)
                if override.returncode == 0:
                    print('Manual review (dpkg override):', repr(path), override.stdout.strip())
                    continue
                if override.returncode != 1 or override.stderr:
                    raise ValueError('cannot verify dpkg statoverride')
                if group == 'Service configs' and old[:2] != [0, 0]:
                    print('Manual review (service-specific ownership):', repr(path), describe(old))
                    continue
                if group == 'Accounts' and path in ('/etc/shadow', '/etc/gshadow') and old[1] == 0:
                    gid = 0
                # Retain stricter access. Never propagate set-id or executable bits to configs.
                mode = old[2] & limit
                if directory:
                    if not mode & 0o100:
                        raise ValueError('owner lacks directory traversal; review manually')
                if (group == 'SSH server' and path.endswith('_key') and old[1] != 0):
                    print('Manual host-key group review:', repr(path), describe(old))
                    continue
                if group == 'Home directories' and (old[0] != uid or path.count('/') != 2):
                    print('Manual home ownership review:', repr(path))
                    continue
                new = [uid, gid, mode]
                print(repr(path), describe(old), '->', describe(new))
                if old != new:
                    st = os.fstat(fd)
                    records.append(dict(path=path, identity=[st.st_dev, st.st_ino],
                                        directory=directory, before=old, after=new))
        except FileNotFoundError:
            continue
        except errors as err:
            print('Skipped', repr(path), err)
    if not records or not approve('Apply the displayed changes for ' + group + '?'):
        return
    with tempfile.NamedTemporaryFile('w', dir=backup_dir, prefix='metadata-', suffix='.json',
                                     delete=False) as journal:
        json.dump(dict(group=group, records=records), journal)
        journal.flush()
        os.fsync(journal.fileno())
    directory_fd = os.open(backup_dir, os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    print('Restore through option 17:', journal.name)
    if not apply(group, records):
        unsuccessful.append(group)

def files(patterns, mode, gid=0):
    return [(path, 0, gid, mode, False) for pattern in patterns.split()
            for path in sorted(glob.glob(pattern))]

def restore():
    for path in sorted(glob.glob('/var/backups/round1-*/metadata-*.json'), reverse=True):
        try:
            with checked(path) as fd:
                if metadata(fd) != [0, 0, 0o600]:
                    raise ValueError('unsafe journal owner or mode')
                with os.fdopen(os.dup(fd)) as f:
                    saved = json.load(f)
            print('\n' + path)
            for item in saved['records']:
                print(repr(item['path']), 'restore', describe(item['before']))
            if approve('Restore this group?'):
                if not apply(saved['group'], saved['records'], restoring=True):
                    unsuccessful.append(saved['group'])
        except (KeyError, TypeError, OSError, ValueError, subprocess.CalledProcessError) as err:
            print('Skipped journal:', repr(path), err)

def personal_keys(account):
    home = account.pw_dir
    folder = home + '/.ssh'
    # Inspect user-controlled paths without following links or reading key contents.
    try:
        with checked(home, True) as home_fd:
            flags = os.O_DIRECTORY | os.O_NOFOLLOW
            fd = os.open('.ssh', flags, dir_fd=home_fd)
            try:
                st = os.fstat(fd)
                if st.st_uid != account.pw_uid or st.st_mode & 0o077:
                    print('Manual SSH directory review:', repr(folder))
                for name in os.listdir(fd):
                    if name != 'authorized_keys' and not (name.startswith('id_') and not name.endswith('.pub')):
                        continue
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or
                        st.st_uid != account.pw_uid or st.st_mode & 0o177):
                        print('Manual SSH key review:', repr(folder + '/' + name),
                              'uid', st.st_uid, 'mode', oct(stat.S_IMODE(st.st_mode)))
            finally:
                os.close(fd)
    except FileNotFoundError:
        pass
    except errors as err:
        print('Manual SSH path review:', repr(folder), err)

if approve('Open saved metadata for restoration?'):
    restore()
else:
    shadow = grp.getgrnam('shadow').gr_gid
    review('Accounts', files('/etc/passwd /etc/group', 0o644) +
           files('/etc/shadow /etc/gshadow', 0o640, shadow))
    review('Sudo', files('/etc/sudoers /etc/sudoers.d/*', 0o440))
    review('Login policy', files('/etc/pam.d/* /etc/login.defs /etc/pam.conf '
           '/etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf '
           '/etc/security/faillock.conf /etc/security/access.conf /etc/security/limits.conf', 0o644))
    review('SSH server', files('/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf '
           '/etc/ssh/ssh_host_*_key.pub', 0o644) + files('/etc/ssh/ssh_host_*_key', 0o600))
    review('Service configs', files('/etc/apache2/apache2.conf /etc/nginx/nginx.conf '
           '/etc/rsyslog.conf /etc/postfix/main.cf /etc/vsftpd.conf /etc/samba/smb.conf', 0o644))
    homes = []
    for account in pwd.getpwall():
        if account.pw_uid == 0 or (1000 <= account.pw_uid < 65534 and account.pw_dir.startswith('/home/')):
            personal_keys(account)
            if account.pw_uid:
                homes.append((account.pw_dir, account.pw_uid, account.pw_gid, 0o750, True))
    review('Home directories', homes)
if unsuccessful:
    sys.exit('Incomplete permission changes: ' + ', '.join(unsuccessful))
PYTHON
}

review_activity() {
    local pid user report="$BACKUP_DIR/listeners-and-scheduled-tasks.txt"
    {
        echo '=== Programs accepting network connections ==='
        ss -lntup || echo "[!] Listener inventory unavailable."
        echo '=== Full commands for those listening programs ==='
        while IFS= read -r pid; do ps -p "$pid" -o pid,user,args; done < <(
            ss -lntup | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -nu)
        echo '=== System scheduled commands ==='
        for user in /etc/crontab /etc/cron.d/*; do
            [[ -f $user ]] || continue
            printf '\nFile: %s\n' "$user"; cat -- "$user"
        done
        echo '=== Per-user scheduled commands ==='
        while IFS= read -r user; do
            printf '\nAccount: %s\n' "$user"; crontab -u "$user" -l 2>/dev/null
        done < <(printf 'root\n'; human_users)
        echo '=== System timers ==='
        systemctl list-timers --all --no-pager
    } | tee "$report" || { echo "[!] Activity report incomplete."; return 1; }
    echo "[+] Review saved to: $report"
    echo 'An unfamiliar program is not automatically malicious. Compare with the README or show your captain.'
}

review_archives() {
    local file
    echo 'Review software archives in user/download locations. Keep authorized files and forensic evidence.'
    while IFS= read -r -d '' file; do
        printf '\nArchive: %q\n' "$file"
        quarantine_match "$file"
    done < <(find /home /opt /usr/local /usr/games /tmp -type f \( -iname '*.zip' -o -iname '*.7z' -o -iname '*.rar' -o -iname '*.tgz' -o -iname '*.tar.gz' \) -print0 2>/dev/null)
}

# ---------------------------------------------------------------- Kernel modules
kernel_modules() {
    local file=/etc/modprobe.d/round1-blacklist.conf module
    local -a modules=(cramfs freevxfs jffs2 hfs hfsplus udf dccp sctp rds tipc)
    # Snap packages need squashfs, so it is only blocked when snapd is absent.
    command -v snap >/dev/null || modules+=(squashfs)
    echo 'Block rarely used filesystems and network protocols from loading:'
    printf '  %s\n' "${modules[@]}"
    ask 'Block these kernel modules?' || return
    if ask 'Also block USB storage (usb-storage)? Say no if you need USB drives in this VM.'; then
        modules+=(usb-storage)
    fi
    safe_config "$file" || return 1
    [[ ! -f $file ]] || backup "$file" || return
    { echo '# Managed by round1.sh'
      for module in "${modules[@]}"; do printf 'install %s /bin/false\nblacklist %s\n' "$module" "$module"; done
    } > "$file" && chmod 644 "$file" || return
    for module in "${modules[@]}"; do
        if lsmod | awk 'NR > 1 {print $1}' | grep -Fxq "${module//-/_}"; then
            echo "[*] $module is loaded right now; it stays loaded until reboot."
        fi
    done
    echo "[+] Wrote $file"
}

# ---------------------------------------------------------------- Sudo
sudo_hardening() {
    local drop=/etc/sudoers.d/90-round1 tmp old='' file num line
    local -a picks=()
    select_admin && check_sudo_access || {
        echo 'Cannot verify an authorized non-root administrator with root shell access. Review sudo manually.'
        return 1
    }
    echo 'Safe sudo defaults: use_pty, log to /var/log/sudo.log, 5-minute timeout, 3 tries, env_reset.'
    if ask 'Install these sudo defaults?'; then
        safe_config "$drop" || return 1
        tmp=$BACKUP_DIR/sudoers-new
        printf '%s\n' 'Defaults use_pty' 'Defaults logfile="/var/log/sudo.log"' \
            'Defaults timestamp_timeout=5' 'Defaults passwd_tries=3' 'Defaults env_reset' > "$tmp" || return 1
        if [[ -f $drop ]]; then backup "$drop" || return; old=$SAVED; fi
        if visudo -cqf "$tmp" && install -o root -g root -m 440 "$tmp" "$drop" && visudo -cq && check_sudo_access; then
            echo "[+] Installed $drop"
        else
            restore_config "$old" "$drop" && visudo -cq && check_sudo_access || echo '[!] Sudo rollback verification failed.'
            echo '[!] Sudo defaults failed. Check fresh sudo access.'
            return 1
        fi
    fi
    echo 'Reviewing sudo grants. Standard ones (root, %sudo, %admin with plain ALL) are skipped.'
    echo 'NOPASSWD, !authenticate and grants to single users are common planted vulnerabilities.'
    for file in /etc/sudoers /etc/sudoers.d/*; do
        [[ -f $file ]] || continue
        picks=()
        while IFS=: read -r num line <&3; do
            printf '\n%s line %s:\n  %s\n' "$file" "$num" "$line"
            if ask 'Comment out this grant? (Say no if the README authorizes it)'; then picks+=("$num"); fi
        done 3< <(grep -nE '^[[:blank:]]*[^#[:blank:]]' -- "$file" |
            grep -vE '^[0-9]+:[[:blank:]]*(Defaults|(User|Runas|Host|Cmnd)_Alias|@include|#include)' |
            grep -vE '^[0-9]+:[[:blank:]]*(root|%sudo|%admin)[[:blank:]]+ALL[[:blank:]]*=[[:blank:]]*\(ALL(:ALL)?\)[[:blank:]]+ALL[[:blank:]]*$')
        (( ${#picks[@]} )) || continue
        backup "$file" || return
        old=$SAVED
        tmp=$BACKUP_DIR/sudoers-edit
        cp -- "$file" "$tmp" || return
        for num in "${picks[@]}"; do sed -i "${num}s/^/# round1 disabled: /" "$tmp" || return 1; done
        if visudo -cqf "$tmp" && replace_contents "$tmp" "$file" && visudo -cq && check_sudo_access; then
            echo "[+] Updated $file"
        else
            restore_config "$old" "$file" && visudo -cq && check_sudo_access || echo '[!] Sudo rollback verification failed.'
            return 1
        fi
    done
}

# ---------------------------------------------------------------- Cron
cron_cleanup() {
    local user line file num changed
    local -a lines=() kept=() picks=()
    echo 'Review each scheduled command. Remove reverse shells, downloads (curl/wget | sh), odd scripts.'
    echo 'Keep anything the README or forensics questions still need.'
    while IFS= read -r user <&3; do
        [[ $user =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*\$?$ ]] || continue
        local current
        current=$(crontab -u "$user" -l 2>/dev/null) || { echo "[*] No readable crontab for $user."; continue; }
        mapfile -t lines <<< "$current"
        printf '%s\n' "${lines[@]}" | grep -qE '^[[:blank:]]*[^#[:blank:]]' || continue
        printf '%s\n' "${lines[@]}" > "$BACKUP_DIR/crontab-$user-$(date +%H%M%S%N)" || return 1
        kept=() changed=no
        for line in "${lines[@]}"; do
            if [[ $line =~ ^[[:blank:]]*(#|$) || $line =~ ^[[:blank:]]*[A-Za-z_]+= ]]; then kept+=("$line"); continue; fi
            printf '\n[%s crontab] %s\n' "$user" "$line"
            if ask 'Remove this entry?'; then changed=yes; else kept+=("$line"); fi
        done
        if [[ $changed == yes ]]; then
            local observed
            observed=$(crontab -u "$user" -l) && [[ $observed == "$current" ]] ||
                { echo "Crontab changed or unreadable for $user. Review again."; return 1; }
            printf '%s\n' "${kept[@]}" | crontab -u "$user" - || return 1
            echo "[+] Saved crontab for $user"
        fi
    done 3< <(printf 'root\n'; human_users)
    # Drop-in files that no package installed are the usual hiding place.
    for file in /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
        [[ -f $file ]] || continue
        local owner status
        if owner=$(dpkg-query -S -- "$file" 2>&1); then continue; else status=$?; fi
        [[ $status == 1 && $owner == "dpkg-query: no path found matching pattern "* ]] ||
            { printf '[!] Unverified package ownership: %q\n' "$file"; continue; }
        printf '\n[!] Not installed by any package: %s\n' "$file"
        head -n 15 -- "$file" | sed 's/^/  | /'
        if ask 'Back up and remove this file?'; then backup "$file" && rm -- "$file"; fi
    done
    [[ -f /etc/crontab ]] || return 0
    echo 'Lines in /etc/crontab (the standard ones run cron.hourly/daily/weekly/monthly through run-parts):'
    picks=()
    while IFS=: read -r num line <&3; do
        printf '\n/etc/crontab line %s:\n  %s\n' "$num" "$line"
        if ask 'Comment out this line?'; then picks+=("$num"); fi
    done 3< <(grep -nE '^[[:blank:]]*[^#[:blank:]]' /etc/crontab | grep -vE '^[0-9]+:[[:blank:]]*[A-Za-z_]+=')
    (( ${#picks[@]} )) || return 0
    backup /etc/crontab || return
    for num in "${picks[@]}"; do sed -i "${num}s/^/# round1 disabled: /" /etc/crontab || return 1; done
    echo '[+] /etc/crontab updated.'
}

# ---------------------------------------------------------------- SUID / SGID
suid_review() {
    local file name pkg mode identity old_mode
    local -A normal=()
    for name in su sudo passwd chsh chfn gpasswd newgrp mount umount pkexec fusermount fusermount3 \
        ntfs-3g dbus-daemon-launch-helper ssh-keysign polkit-agent-helper-1 Xorg.wrap unix_chkpwd \
        pam_extrausers_chkpwd chage expiry crontab ssh-agent dotlockfile mlocate plocate write wall \
        bsd-write snap-confine at ping ping6 traceroute6.iputils mount.nfs mount.cifs lxc-user-nic \
        chrome-sandbox utempter vmware-user-suid-wrapper mail-lock mail-unlock mail-touchlock lockfile \
        dmcrypt-get-device pppd mount.ecryptfs_private umount.ecryptfs_private; do normal[$name]=1; done
    echo 'Looking for unusual SUID/SGID programs (for example a root-owned copy of bash, find or python).'
    while IFS= read -r -d '' file <&3; do
        pkg=$(dpkg -S -- "$file" 2>/dev/null || dpkg -S -- "${file#/usr}" 2>/dev/null)
        if [[ -n ${normal[${file##*/}]:-} && -n $pkg ]]; then continue; fi
        if ! safe_parent "$file" || [[ -L $file || ! -f $file || $(stat -c %h -- "$file") != 1 ]]; then
            printf 'Manual SUID/SGID path review: %q\n' "$file"; continue
        fi
        identity=$(stat -c '%d:%i:%a:%u:%g' -- "$file") || continue
        mode=$(stat -c '%A %U:%G' -- "$file")
        printf '\n[!] %s  %s\n    Package: %s\n' "$mode" "$file" "${pkg%%:*}"
        [[ -n $pkg ]] || echo '    Not installed by any package.'
        if ask 'Remove the SUID/SGID bit from this file?'; then
            [[ $(stat -c '%d:%i:%a:%u:%g' -- "$file") == "$identity" ]] || { echo 'File changed. Skipped.'; continue; }
            old_mode=$(stat -c %a -- "$file") || return 1
            printf '%s %q\n' "$old_mode" "$file" >> "$BACKUP_DIR/suid-modes-before.txt" || return 1
            chmod u-s,g-s -- "$file" && echo "[+] Now: $(stat -c '%A' -- "$file")"
        fi
    done 3< <(find / -xdev \( -path /proc -o -path /sys -o -path /snap \) -prune -o \
                -type f -perm /6000 -print0 2>/dev/null)
    echo "[*] Original modes are saved in $BACKUP_DIR/suid-modes-before.txt (restore with chmod)."
}

# ---------------------------------------------------------------- Updates
auto_updates() {
    local file=/etc/apt/apt.conf.d/20auto-upgrades
    echo 'Daily package-list checks and automatic security updates.'
    ask 'Turn on automatic updates?' || return
    if [[ $(dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null) != 'install ok installed' ]]; then
        apt-get install unattended-upgrades || return
    fi
    safe_config "$file" || return 1
    [[ ! -f $file ]] || backup "$file" || return
    printf '%s\n' 'APT::Periodic::Update-Package-Lists "1";' 'APT::Periodic::Download-Upgradeable-Packages "1";' \
        'APT::Periodic::Unattended-Upgrade "1";' 'APT::Periodic::AutocleanInterval "7";' > "$file" &&
        chmod 644 "$file" || return
    echo '[*] Effective settings (a later file in /etc/apt/apt.conf.d can still override them):'
    apt-config dump | grep -E '^APT::Periodic::(Update-Package-Lists|Unattended-Upgrade|Download-Upgradeable-Packages) '
}

# ---------------------------------------------------------------- Login screen
login_screen() {
    local dropin=/etc/lightdm/lightdm.conf.d/90-round1.conf main=/etc/lightdm/lightdm.conf gdm
    echo 'Current guest/automatic login settings:'
    grep -HnE '^[[:blank:]]*(allow-guest|autologin-[a-z-]+|AutomaticLogin[A-Za-z]*|TimedLogin[A-Za-z]*)[[:blank:]]*=' \
        /usr/share/lightdm/lightdm.conf.d/*.conf /etc/lightdm/lightdm.conf.d/*.conf "$main" /etc/gdm3/{custom,daemon}.conf 2>/dev/null |
        sed 's/^/  /' || echo '  (none set)'
    ask 'Disable guest login and automatic login?' || return
    if [[ -d /etc/lightdm ]]; then
        safe_parent /etc/lightdm/child || return 1
        mkdir -p /etc/lightdm/lightdm.conf.d || return 1
        safe_config "$dropin" || return 1
        [[ ! -f $dropin ]] || backup "$dropin" || return
        printf '[Seat:*]\nallow-guest=false\nautologin-guest=false\nautologin-user=\nautologin-user-timeout=0\n' > "$dropin" &&
            chmod 644 "$dropin" || return 1
        # lightdm.conf is read last, so its own autologin/guest lines must go too.
        if [[ -f $main ]] && grep -qE '^[[:blank:]]*(allow-guest|autologin-[a-z-]+)[[:blank:]]*=' "$main"; then
            backup "$main" && sed -i -E 's/^([[:blank:]]*(allow-guest|autologin-[a-z-]+)[[:blank:]]*=)/#\1/' "$main" || return 1
        fi
        echo '[+] LightDM: guest and automatic login off (takes effect at next login screen).'
    fi
    for gdm in /etc/gdm3/{custom,daemon}.conf; do
        [[ -f $gdm ]] || continue
        backup "$gdm" || return
        sed -i -E 's/^([[:blank:]]*(AutomaticLoginEnable|TimedLoginEnable)[[:blank:]]*=).*/\1false/I' "$gdm" || return 1
        echo "[+] Reviewed automatic login settings in $gdm."
    done
}

# ---------------------------------------------------------------- AppArmor / fail2ban
fail2ban_jail() {
    printf '[sshd]\nenabled = true\nbackend = %s\nmaxretry = 5\nfindtime = 15m\nbantime = 15m\n' "$1"
}

fail2ban_property() {
    local value
    if ! value=$(timeout -k 1 2 systemctl show -p "$1" --value -- fail2ban.service) || [[ -z $value ]]; then
        echo "[!] Cannot verify Fail2Ban $1." >&2
        return 1
    fi
    printf '%s\n' "$value"
}

# A newly started process can be active before it has read its configuration.
wait_fail2ban() {
    local check=$1 service_state status attempt
    for ((attempt=0; attempt<10; attempt++)); do
        service_state=$(fail2ban_property ActiveState) || return 1
        case $service_state in
            active)
                if timeout -k 1 2 fail2ban-client ping >/dev/null 2>&1; then
                    if [[ $check != sshd ]]; then echo active; return 0; fi
                    if status=$(timeout -k 1 2 fail2ban-client status sshd 2>&1) &&
                       [[ $'\n'$status == *$'\nStatus for the jail: sshd\n'* ]] &&
                       [[ ${2:-} != systemd || $status =~ Journal[[:blank:]]matches:[[:blank:]]+[^[:space:]] ]]; then
                        printf '%s\n' "$status"
                        return 0
                    fi
                fi ;;
            inactive|failed)
                if [[ $check == snapshot ]]; then echo "$service_state"; return 0; fi
                [[ $service_state != failed ]] || break ;;
            activating|deactivating|reloading|refreshing) ;;
            *) break ;;
        esac
        sleep 1 || return 1
    done
    echo "[!] Fail2Ban $check check failed (state=$service_state). ${status:-Check the service journal.}" >&2
    return 1
}

# Only the failed invocation from this installation can qualify. Never reset a failure.
fail2ban_log_failure() {
    local invocation=$1
    [[ $invocation =~ ^[0-9a-f]{32}$ && ! $invocation =~ ^0+$ ]] &&
        [[ $(fail2ban_property Result) == exit-code ]] || return 1
    journalctl -b --no-pager -o cat _SYSTEMD_UNIT=fail2ban.service "_SYSTEMD_INVOCATION_ID=$invocation" |
        awk '/Have not found any log file for sshd jail[[:space:]]*$/ {found=1; next}
             /Async configuration of server failed[[:space:]]*$/ {next}
             /ERROR|CRITICAL|Traceback/ {other=1}
             END {exit !(found && !other)}'
}

apparmor_fail2ban() {
    local jail=/etc/fail2ban/jail.d/round1.local backend=auto
    if ask 'Make sure AppArmor is installed and running?'; then
        local pkg
        for pkg in apparmor apparmor-utils; do
            if [[ $(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null) != 'install ok installed' ]]; then
                apt-get install "$pkg" || return
            fi
        done
        systemctl enable --now apparmor || return 1
        aa-status 2>/dev/null | grep -E 'profiles are (loaded|in enforce mode|in complain mode)'
    fi
    [[ -x /usr/sbin/sshd ]] || return 0
    ask 'Install fail2ban to ban addresses after 5 failed SSH logins (15 minutes)?' || return
    local package load fresh=no invocation='' current
    local old='' boot running prior desired other tmp changed_service=no previous_check=server
    package=$(dpkg-query -W -f='${Package} ${db:Status-Status}\n' | awk '$1=="fail2ban" {print $2}') ||
        { echo '[!] Cannot verify Fail2Ban package state.'; return 1; }
    if [[ $package != installed ]]; then
        case $package in
            ''|not-installed|config-files) ;;
            *) echo "[!] Review incomplete Fail2Ban package state ($package) before retrying."; return 1 ;;
        esac
        load=$(fail2ban_property LoadState) || return 1
        if [[ $load != not-found || $(fail2ban_property ActiveState) != inactive ]]; then
            echo '[!] Found a pre-existing or masked Fail2Ban unit. Review before installing.'
            return 1
        fi
        if [[ $package != config-files && ! -e /etc/fail2ban && ! -L /etc/fail2ban ]]; then fresh=yes; fi
        echo '[*] Package installation and its startup effects are separate and will not be rolled back.'
        if ! apt-get install fail2ban || ! package=$(dpkg-query -W -f='${db:Status-Status}' fail2ban) ||
           [[ $package != installed ]]; then
            echo '[!] Fail2Ban installation incomplete. Check APT and service state. Package changes may remain.'
            return 1
        fi
    fi
    [[ -f /var/log/auth.log ]] || backend=systemd
    if [[ $backend == systemd ]] && ! /usr/bin/python3 -I -c 'from systemd.journal import Reader'; then
        echo '[!] Journal backend unavailable. Check python3-systemd before configuring Fail2Ban.'
        return 1
    fi
    boot=$(fail2ban_property UnitFileState) || return 1
    case $boot in
        enabled|disabled|enabled-runtime) ;;
        *) echo "[!] Masked or unsupported Fail2Ban boot state ($boot). Leaving it alone."; return 1 ;;
    esac
    running=$(wait_fail2ban snapshot) || return 1
    prior=$running
    if [[ $running == failed ]]; then
        if [[ $fresh != yes || $backend != systemd ]] ||
           ! invocation=$(fail2ban_property InvocationID) ||
           ! fail2ban_log_failure "$invocation"; then
            echo '[!] Existing or unexplained Fail2Ban failure. Check the journal. No failure was cleared.'
            return 1
        fi
        echo '[*] New installation failed for missing sshd logs. Retrying with the journal after validation.'
        echo '[*] If activation fails, recovery targets a stopped service. The original failure cannot be recreated.'
        prior=inactive
    fi
    valid_unit_state "$boot" "$prior" || { echo 'Cannot snapshot fail2ban service state.'; return 1; }
    desired=$boot
    if [[ $boot == disabled || $running == inactive ]]; then
        [[ $boot != disabled ]] || desired=enabled
        ask "Fail2Ban is $running / $boot. Start it now with boot state $desired?" ||
            { echo '[*] Keeping the existing Fail2Ban state.'; return 1; }
    fi
    for other in /etc/fail2ban/jail.local /etc/fail2ban/jail.d/*.local; do
        [[ $other != "$jail" && ( -e $other || -L $other ) ]] || continue
        echo '[!] Other local jail settings exist. This preset can override SSH settings or be overridden.'
        ask 'Have you reviewed those settings and approved the SSH preset?' || return 1
        break
    done
    safe_config "$jail" || return 1
    if [[ -f $jail ]]; then
        if ! cmp -s "$jail" <(fail2ban_jail auto) && ! cmp -s "$jail" <(fail2ban_jail systemd); then
            echo "[!] Preserving custom $jail. Review manually."
            return 1
        fi
        backup "$jail" || return 1
        old=$SAVED
    fi
    if [[ $running == active ]]; then
        fail2ban-client -t || { echo '[!] Current configuration cannot be safely restarted. Review manually.'; return 1; }
        if timeout -k 1 2 fail2ban-client status sshd >/dev/null 2>&1; then previous_check=sshd; fi
    fi
    tmp=$(mktemp -- "$jail.XXXXXXXX") || return 1
    if ! { if [[ -n $old ]]; then cp --preserve=all -- "$old" "$tmp"; else chmod 644 "$tmp"; fi; } ||
       ! fail2ban_jail "$backend" > "$tmp" || ! safe_config "$jail" ||
       { [[ -n $old ]] && ! cmp -s -- "$old" "$jail"; } ||
       { [[ -z $old ]] && [[ -e $jail ]]; } || ! mv -fT -- "$tmp" "$jail"; then
        rm -f -- "$tmp"
        echo '[!] Fail2Ban file changed or could not be saved. Review the current file.'
        return 1
    fi
    if fail2ban-client -t && safe_config "$jail" && cmp -s "$jail" <(fail2ban_jail "$backend") &&
       [[ $(fail2ban_property UnitFileState) == "$boot" && $(fail2ban_property ActiveState) == "$running" ]] &&
       { [[ -z $invocation ]] || [[ $(fail2ban_property InvocationID) == "$invocation" ]]; } &&
       { changed_service=yes; [[ $boot == "$desired" ]] || systemctl enable fail2ban; } &&
       systemctl restart fail2ban && wait_fail2ban sshd "$backend" &&
       [[ $(fail2ban_property UnitFileState) == "$desired" ]]; then
        echo '[+] Fail2Ban is responding and the sshd jail reported status.'
        return 0
    fi
    echo '[!] Fail2Ban validation, state check or activation failed.'
    if ! safe_config "$jail" || ! cmp -s "$jail" <(fail2ban_jail "$backend"); then
        echo '[!] Cannot verify the jail file is still ours. Recovery stopped. Review file and service manually.'
        return 1
    fi
    if ! restore_config "$old" "$jail"; then
        echo '[!] Jail recovery failed. Check configuration and service state manually before restarting.'
        return 1
    fi
    if [[ $changed_service == yes ]]; then
        # restore_unit can unmask a service. Never undo an unexpected boot-state change.
        if ! current=$(fail2ban_property UnitFileState) || [[ $current != "$boot" && $current != "$desired" ]]; then
            echo '[!] Jail file restored. Cannot safely restore the changed or unknown boot state. Review manually.'
            return 1
        fi
        if ! restore_unit fail2ban.service "$boot" "$prior" ||
           { [[ $prior == active ]] && ! { systemctl restart fail2ban && wait_fail2ban "$previous_check"; }; }; then
            echo '[!] Jail file restored but Fail2Ban service recovery failed. Verify running and boot states manually.'
            return 1
        fi
    fi
    echo '[!] Previous jail file state restored. Check Fail2Ban and any package changes separately.'
    return 1
}

guided_walkthrough() {
    local section reply
    echo 'Each section explains its purpose and asks before changing anything.'
    echo 'Use the README for decisions about authorized users, groups, services and files.'
    for section in audit_users password_strength account_lockout blank_passwords manage_groups \
        configure_login_defs password_ages remove_nullok secure_permissions sudo_hardening \
        sysctl_hardening kernel_modules login_screen audit_services audit_packages configure_ufw \
        configure_ssh configure_apache apparmor_fail2ban auto_updates cron_cleanup suid_review \
        find_media review_archives update_packages review_activity; do
        "$section" || echo "[*] Section declined, incomplete, or failed: $section. Review its output."
        read -r -p 'Press Enter for the next section, or type q to stop the walkthrough: ' reply || return
        [[ ${reply,,} != q ]] || return
    done
}

if (( EUID != 0 )); then printf 'Run from the guest console: sudo bash %q\n' "$0"; exit 1; fi
MAIN_USER=${SUDO_USER:-$(logname 2>/dev/null || echo root)}
safe_parent /var/backups/child || { echo "Unsafe backup directory. Stopping before changes."; exit 1; }
BACKUP_DIR=$(mktemp -d /var/backups/round1-XXXXXXXX) || exit 1
SAVED=''
echo 'Run from the VM desktop. Read the current README and finish relevant forensics first.'
echo "Backups: $BACKUP_DIR"
echo 'New to Linux? Choose 28 for a guided walkthrough, or choose a section below.'
while :; do
    cat <<'MENU'

 1) Audit users and sudo/admin membership
 2) Audit services  (SAY NO TO CRITICAL SERVICES)
 3) Review software and unmanaged filename matches
 4) Configure UFW
 5) Configure SSH
 6) Configure Apache2 (three settings)
 7) Password ages and account expiration dates
 8) Configure /etc/login.defs
 9) Remove nullok from /etc/pam.d/common-auth
10) Kernel and network hardening (sysctl, SYN cookies, no core dumps)
11) Find and review OGG / MP4 / MP3 files in /home
12) APT update and upgrade
13) Require stronger NEW passwords (minimum 12 characters)
14) Temporary lockout after failed logins
15) Find empty passwords / lock a blank root password
16) Create groups and review their members
17) Review or restore sensitive file and home permissions
18) Review listening programs and scheduled tasks
19) Find and review software archives
20) Block unused kernel modules
21) Sudo defaults and sudoers grant review
22) Clean up scheduled tasks (cron)
23) Find unusual SUID/SGID programs
24) Turn on automatic updates
25) Disable guest and automatic login
26) AppArmor and fail2ban
27) Restore services disabled by option 2
28) Guided walkthrough (asks before changes)
 0) Exit
MENU
    read -r -p 'Choose a number: ' choice || break
    case $choice in
        1) audit_users ;; 2) audit_services ;; 3) audit_packages ;; 4) configure_ufw ;;
        5) configure_ssh ;; 6) configure_apache ;; 7) password_ages ;; 8) configure_login_defs ;;
        9) remove_nullok ;; 10) sysctl_hardening ;; 11) find_media ;; 12) update_packages ;;
        13) password_strength ;; 14) account_lockout ;; 15) blank_passwords ;; 16) manage_groups ;;
        17) secure_permissions ;; 18) review_activity ;; 19) review_archives ;; 20) kernel_modules ;;
        21) sudo_hardening ;; 22) cron_cleanup ;; 23) suid_review ;; 24) auto_updates ;;
        25) login_screen ;; 26) apparmor_fail2ban ;; 27) restore_services ;;
        28) guided_walkthrough ;;
        0) break ;; *) echo 'Choose a number from the menu.' ;;
    esac || echo "[*] Section declined, incomplete, or failed. Review its output."
done