# shellcheck shell=bash
# guard.sh - platform and authorization guards. Sourced before everything else.
# Nothing in this file changes the system.

guard_linux() {
  if [ "$(uname -s 2>/dev/null)" != "Linux" ]; then
    echo "cpkit: refusing to run on '$(uname -s 2>/dev/null || echo unknown)'. This toolkit is Linux-only." >&2
    exit 64
  fi
}

# os_field KEY -> value from /etc/os-release (file is parsed, never sourced)
os_field() {
  [ -r /etc/os-release ] || return 1
  sed -n "s/^$1=//p" /etc/os-release | head -n 1 | tr -d '"'
}

guard_is_debian12() {
  [ "$(os_field ID)" = "debian" ] && [ "$(os_field VERSION_ID)" = "12" ]
}

guard_is_derivative() {
  case " $(os_field ID) $(os_field ID_LIKE) " in
    *" debian "*|*" ubuntu "*) return 0 ;;
  esac
  return 1
}

# guard_apply: every fixer calls this. All conditions must hold.
guard_apply() {
  [ "$(uname -s 2>/dev/null)" = "Linux" ] || return 1
  [ "${EUID:-$(id -u)}" -eq 0 ] || return 1
  [ "${BASH_VERSINFO[0]:-0}" -ge 5 ] || return 1
  if ! guard_is_debian12; then
    [ "${CPKIT_DERIVATIVE_OK:-0}" = "1" ] || return 1
    guard_is_derivative || return 1
  fi
  [ "${CPKIT_APPLY_AUTHORIZED:-0}" = "1" ] || return 1
  return 0
}

# guard_explain: human-readable reason guard_apply fails
guard_explain() {
  if [ "$(uname -s 2>/dev/null)" != "Linux" ]; then echo "not Linux"; return; fi
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then echo "not root"; return; fi
  if [ "${BASH_VERSINFO[0]:-0}" -lt 5 ]; then echo "bash 5 or later required"; return; fi
  if ! guard_is_debian12; then
    if [ "${CPKIT_DERIVATIVE_OK:-0}" != "1" ] || ! guard_is_derivative; then
      echo "not Debian 12 (found: $(os_field ID) $(os_field VERSION_ID))"; return
    fi
  fi
  if [ "${CPKIT_APPLY_AUTHORIZED:-0}" != "1" ]; then echo "apply was not authorized in this session"; return; fi
  echo "ok"
}

# guard_toolkit_perms DIR: toolkit files run as root, so they must not be
# writable by group or other.
guard_toolkit_perms() {
  local bad
  bad=$(find "$1" -type f -perm /022 2>/dev/null | head -n 5)
  if [ -n "$bad" ]; then
    echo "cpkit: toolkit files are writable by group/other; refusing to modify the system." >&2
    echo "$bad" | sed 's/^/  /' >&2
    echo "Fix inside the VM with:  chmod -R go-w '$1'" >&2
    return 1
  fi
  return 0
}
