# shellcheck shell=bash
# 70_docker.sh - Docker daemon, compose files, registry credentials, running
# containers. Active only when Docker or a compose file is present.
# Container state is read with 'docker ps' / 'docker inspect' only; nothing is
# executed inside a container. Compose edits are validated with
# 'docker compose config' when available and reverted on failure.

DOCKER_REGISTRY_OK_RE='^(docker\.io|registry-1\.docker\.io|ghcr\.io|quay\.io|registry\.k8s\.io|mcr\.microsoft\.com|gcr\.io|public\.ecr\.aws|lscr\.io)$'

_compose_files() {
  find /opt /srv /home /root /etc /var/www /usr/local -maxdepth 6 -type f \
    \( -name 'docker-compose*.yml' -o -name 'docker-compose*.yaml' -o -name 'compose*.yml' -o -name 'compose*.yaml' \) 2>/dev/null
}

mod_docker_applicable() {
  if have docker || [ -d /etc/docker ]; then return 0; fi
  [ -n "$(_compose_files | head -n 1)" ]
}

mod_docker_types() {
  deftype docker.compose_privileged policy     2 med  none fxm_validated   auto "Change 'privileged: true' to false in the compose file (validated)"
  deftype docker.compose_item       suspicious 2 med  none fxm_validated   auto "Remove this list item from the compose file (and its key if it becomes empty; validated)"
  deftype docker.compose_key        suspicious 2 med  none fxm_validated   auto "Remove this host-namespace setting from the compose file (validated)"
  deftype docker.compose_image      suspicious 2 high none none            none "Service pulls from an unrecognised registry: remove or replace the service block by hand"
  deftype docker.compose_secret     policy     4 med  none none            none "Credential stored in a compose file: move it to a root-only env file or a secret by hand"
  deftype docker.insecure_registry  policy     2 low  none fx_json_del_key auto "Remove insecure-registries from /etc/docker/daemon.json (restart docker afterwards)"
  deftype docker.daemon_tcp         suspicious 4 high none none            none "Docker API is exposed over TCP: remove the tcp:// host by hand and restart docker"
  deftype docker.config_auths       policy     2 low  none fx_json_del_key auto "Remove stored registry credentials (auths) from the user's Docker config"
  deftype docker.sock_perms         policy     4 low  none fx_chmod        auto "Set /var/run/docker.sock to 660 root:docker"
  deftype docker.container          suspicious 4 med  none none            none "Running container has host-level access: fix its compose/run definition and recreate it"
}

mod_docker_detect() {
  local f n line body new img reg h out id
  while IFS= read -r f; do
    inv docker "compose file: $f"
    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      new=$(printf '%s\n' "$body" | sed -E 's/(privileged:[[:space:]]*)["'"'"']?true["'"'"']?/\1false/')
      emit_vline docker.compose_privileged "Compose service runs privileged: $f" "$f" "$n" "$body" compose fx_replace_line "$new"
    done < <(grep -nE '^[[:space:]]*privileged:[[:space:]]*["'"'"']?true' "$f" 2>/dev/null)

    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      case "$body" in *:ro|*:ro\"|*:ro\') continue ;; esac
      emit_vline docker.compose_item "Compose mounts the Docker socket or a host system path: $(printf '%s' "$body" | tr -s ' ')" "$f" "$n" "$body" \
        compose fx_yaml_item_remove
    done < <(grep -nE '^[[:space:]]*-[[:space:]]*["'"'"']?(/var/run/docker\.sock|/run/docker\.sock|/(etc|root|proc|sys|boot)?(/[^:]*)?:/)' "$f" 2>/dev/null)

    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      emit_vline docker.compose_item "Compose adds a dangerous capability or disables confinement: $(printf '%s' "$body" | tr -s ' ')" "$f" "$n" "$body" \
        compose fx_yaml_item_remove
    done < <(grep -nE '^[[:space:]]*-[[:space:]]*["'"'"']?((CAP_)?(SYS_ADMIN|ALL|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH|NET_ADMIN|SYS_RAWIO)["'"'"']?[[:space:]]*$|(seccomp|apparmor)[:=]unconfined)' "$f" 2>/dev/null)

    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      emit_vline docker.compose_key "Compose shares a host namespace: $(printf '%s' "$body" | tr -s ' ')" "$f" "$n" "$body" \
        compose fx_remove_line
    done < <(grep -nE '^[[:space:]]*(pid|ipc|network_mode|userns_mode):[[:space:]]*["'"'"']?host' "$f" 2>/dev/null)

    while IFS= read -r line; do
      n=${line%%:*}; body=${line#*:}
      img=$(printf '%s' "$body" | sed -E 's/^[[:space:]]*image:[[:space:]]*["'"'"']?([^"'"'"'[:space:]]+).*/\1/')
      reg=${img%%/*}
      case "$img" in */*) ;; *) continue ;; esac
      case "$reg" in *.*|*:*) ;; *) continue ;; esac
      if ! [[ $reg =~ $DOCKER_REGISTRY_OK_RE ]]; then
        emit docker.compose_image "$f|$img" "Compose image from an unrecognised registry: $img" "$f:$n: $body"
      fi
    done < <(grep -nE '^[[:space:]]*image:' "$f" 2>/dev/null)

    out=$(grep -nEi '(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY)[A-Z_]*["'"'"']?[[:space:]]*[=:][[:space:]]*["'"'"']?[^[:space:]$"'"'"'{]' "$f" 2>/dev/null \
            | sed -E 's/([=:][[:space:]]*["'"'"']?).*/\1<redacted>/' | sed -n '1,10p')
    if [ -n "$out" ]; then
      emit docker.compose_secret "$f" "Compose file contains inline credentials: $f" "$out"
    fi
  done < <(_compose_files)

  f=/etc/docker/daemon.json
  if [ -f "$f" ]; then
    if grep -q '"insecure-registries"' "$f" && ! tr -d ' \n\t' < "$f" | grep -q '"insecure-registries":\[\]'; then
      emit docker.insecure_registry "$f" "Docker daemon trusts insecure registries" "$(cat "$f")" "$f" insecure-registries
    fi
    if grep -q 'tcp://' "$f"; then
      emit docker.daemon_tcp "$f" "Docker daemon.json exposes the API over TCP" "$(grep -n 'tcp://' "$f")"
    fi
  fi
  out=$(systemctl cat docker.service 2>/dev/null | grep -nE '^ExecStart=.*-H[[:space:]=]*tcp://')
  if [ -n "$out" ]; then emit docker.daemon_tcp unit "docker.service starts the daemon with a TCP listener" "$out"; fi

  if [ -S /var/run/docker.sock ]; then
    out=$(stat -c '%a %U %G' /var/run/docker.sock)
    case "$out" in
      "660 root docker"|"600 root root") ;;
      *) emit docker.sock_perms sock "/var/run/docker.sock has mode/owner '$out'" "$(ls -l /var/run/docker.sock)" /var/run/docker.sock 660 root docker ;;
    esac
  fi

  while IFS=: read -r _n _p _u _g _c h _s; do
    f="$h/.docker/config.json"
    [ -f "$f" ] || continue
    if grep -Eq '"auth"[[:space:]]*:[[:space:]]*"[^"]' "$f"; then
      emit docker.config_auths "$f" "Stored registry credentials in $f" "$(sed -E 's/("auth"[[:space:]]*:[[:space:]]*")[^"]*/\1<redacted>/' "$f" | sed -n '1,20p')" "$f" auths
    fi
  done < /etc/passwd

  if have docker && docker info >/dev/null 2>&1; then
    for id in $(docker ps -q 2>/dev/null); do
      out=$(docker inspect -f '{{.Name}} image={{.Config.Image}} privileged={{.HostConfig.Privileged}} pid={{.HostConfig.PidMode}} net={{.HostConfig.NetworkMode}} caps={{.HostConfig.CapAdd}} binds={{.HostConfig.Binds}}' "$id" 2>/dev/null)
      if printf '%s' "$out" | grep -Eq 'privileged=true|pid=host|net=host|docker\.sock|SYS_ADMIN|caps=\[ALL| /:/|\[/:/'; then
        emit docker.container "$id" "Running container with host-level access: $(printf '%s' "$out" | cut -d' ' -f1)" "$out"
      else
        inv docker "container: $out"
      fi
    done
  else
    inv docker "docker daemon not reachable: running containers were not inspected"
  fi
}
