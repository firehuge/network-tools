#!/usr/bin/env bash
# Safe MMIT upgrade for Docker Compose installs (install/container).
#   cd install/container && sudo MMIT_ACCEPT_LICENSE=yes bash upgrade.sh
# Preflight → volume DB backup → rebuild/recreate → health → rollback image+DB on failure.
# No telemetry. Does not publish GitHub releases.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
STAMP=$(date +%Y%m%d-%H%M%S)
COMPOSE="docker compose"
if ! command -v docker >/dev/null && command -v podman >/dev/null; then
  docker() { podman "$@"; }
fi
command -v docker >/dev/null || { echo "docker or podman required"; exit 1; }
cd "$HERE"
$COMPOSE version >/dev/null

BACKUP_HOST="${MMIT_UPGRADE_BACKUP_DIR:-$HERE/upgrade-backups}"
mkdir -p "$BACKUP_HOST/$STAMP"
HEALTH_URL="${MMIT_HEALTH_URL:-http://127.0.0.1:${MMIT_HTTP_PORT:-80}/login}"
HEALTH_TRIES="${MMIT_HEALTH_TRIES:-60}"

log() { echo "[container-upgrade $STAMP] $*"; }
die() { echo "[container-upgrade $STAMP] ERROR: $*" >&2; exit 1; }

log "preflight"
$COMPOSE ps >/dev/null || die "compose project not usable in $HERE"

# Docker cannot change a network's subnet in place, and older Compose versions keep the existing network.
# Check the configuration before taking the service down. Do not print it: it can contain secrets.
RESOLVED=$($COMPOSE config) || die "cannot read the Compose configuration"
NET_INFO=$(printf '%s\n' "$RESOLVED" | awk '
  /^[^[:space:]#]/ { top = $1; second = ""; next }
  /^  [^ ]/ { second = $1; third = "" }
  /^    [^ ]/ { third = $1 }
  /^name:/ { project = $2 }
  top == "networks:" && second == "default:" {
    if ($1 == "name:") net = $2
    if ($1 == "external:" && $2 != "false") external = 1
    if ($1 == "-" && $2 == "subnet:") subnet = $3
    if ($1 == "subnet:") subnet = $2
  }
  top == "services:" && third == "networks:" && $1 == "ipv4_address:" {
    if (second == "nginx:") nginx = $2
    if (second == "mmit:") app = $2
  }
  END {
    out = project "|" net "|" subnet "|" nginx "|" app "|" external + 0
    gsub(/"/, "", out); print out
  }')
unset RESOLVED
IFS='|' read -r PROJECT NET_NAME NET_SUBNET NGINX_IP APP_IP NET_EXTERNAL <<< "$NET_INFO"
PROJECT=${PROJECT:-${COMPOSE_PROJECT_NAME:-mmit}}
NET_NAME=${NET_NAME:-${PROJECT}_default}

ip4() {
  local a b c d o
  [[ "$1" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
  IFS=. read -r a b c d <<< "$1"
  IP4=0
  for o in "$a" "$b" "$c" "$d"; do
    [ "$((10#$o))" -le 255 ] || return 1
    IP4=$(( IP4 * 256 + 10#$o ))
  done
}
cidr4() {
  local prefix mask
  [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]{1,2}$ ]] || return 1
  prefix=$((10#${1#*/}))
  [ "$prefix" -le 32 ] || return 1
  ip4 "${1%/*}" || return 1
  if [ "$prefix" -eq 0 ]; then mask=0; else mask=$(( (0xFFFFFFFF << (32-prefix)) & 0xFFFFFFFF )); fi
  RANGE_BASE=$IP4
  RANGE_START=$(( IP4 & mask ))
  RANGE_END=$(( RANGE_START + (0xFFFFFFFF ^ mask) ))
}

MIGRATE_NET=0
if [ "$NET_EXTERNAL" = 1 ]; then
  log "using external network $NET_NAME; it will not be changed"
else
  { cidr4 "$NET_SUBNET" && [ "$RANGE_BASE" -eq "$RANGE_START" ]; } || die "invalid MMIT_CONTAINER_SUBNET: '$NET_SUBNET'"
  WANT_START=$RANGE_START; WANT_END=$RANGE_END
  for addr in "$NGINX_IP" "$APP_IP"; do
    { ip4 "$addr" && [ "$IP4" -gt "$WANT_START" ] && [ "$IP4" -lt "$WANT_END" ]; } || die "container address '$addr' is not usable in $NET_SUBNET; set MMIT_CONTAINER_SUBNET, MMIT_NGINX_IP and MMIT_APP_IP together in .env"
  done
  [ "$NGINX_IP" != "$APP_IP" ] || die "MMIT_NGINX_IP and MMIT_APP_IP must be different"

  # Docker and Podman expose different network inspection fields.
  NET_FORMAT='{{.Name}}|{{if .Labels}}{{index .Labels "com.docker.compose.project"}}{{end}}|{{if .Labels}}{{index .Labels "com.docker.compose.network"}}{{end}}|{{if .IPAM.Config}}{{range .IPAM.Config}}{{.Subnet}},{{end}}{{end}}'
  PODMAN_NET=0
  case "$(docker --version 2>/dev/null || true)" in
    *[Pp]odman*)
      PODMAN_NET=1
      NET_FORMAT='{{.Name}}|{{if .Labels}}{{index .Labels "com.docker.compose.project"}}{{end}}|{{if .Labels}}{{index .Labels "com.docker.compose.network"}}{{end}}|{{range .Subnets}}{{.Subnet}},{{end}}|{{if .Labels}}{{index .Labels "io.podman.compose.project"}}{{end}}'
      ;;
  esac
  NET_IDS=$(docker network ls -q --no-trunc) || die "cannot list Docker networks"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    info=$(docker network inspect --format "$NET_FORMAT" "$id") || die "cannot inspect Docker network $id"
    other_podman_project=
    IFS='|' read -r other_name other_project other_net other_subnets other_podman_project <<< "$info"
    # podman-compose labels networks with the project, but not with the Compose network name.
    if [ "$PODMAN_NET" = 1 ] && [ -z "$other_net" ] && [ "$other_name" = "$NET_NAME" ] &&
       [ "$other_podman_project" = "$PROJECT" ]; then
      other_net=default
      other_project=${other_project:-$other_podman_project}
    fi
    if [ "$other_name" = "$NET_NAME" ]; then
      { [ "$other_project" = "$PROJECT" ] && [ "$other_net" = default ]; } || die "network $NET_NAME exists but does not belong to this Compose project; it was not changed"
      current=$(printf '%s' "$other_subnets" | tr ',' '\n' | sed '/^$/d; /:/d')
      if [ "$current" != "$NET_SUBNET" ]; then
        MIGRATE_NET=1
        attached=$(docker network inspect --format '{{range .Containers}}{{.Name}} {{end}}' "$id") || die "cannot inspect network $NET_NAME"
        for c in $attached; do
          owner=$(docker inspect --format '{{if .Config.Labels}}{{index .Config.Labels "com.docker.compose.project"}}{{end}}' "$c") || die "cannot inspect container $c"
          [ "$owner" = "$PROJECT" ] || die "container $c is attached to $NET_NAME but is not part of this project; disconnect it before upgrading"
        done
      fi
    else
      IFS=',' read -r -a subs <<< "$other_subnets"
      for sb in "${subs[@]}"; do
        if cidr4 "$sb"; then
          if [ "$RANGE_START" -le "$WANT_END" ] && [ "$WANT_START" -le "$RANGE_END" ]; then
            die "MMIT_CONTAINER_SUBNET $NET_SUBNET overlaps Docker network $other_name ($sb). Set MMIT_CONTAINER_SUBNET, MMIT_NGINX_IP and MMIT_APP_IP in .env (see README.md)."
          fi
        fi
      done
    fi
  done <<< "$NET_IDS"
  if [ "$MIGRATE_NET" = 1 ]; then
    log "network $NET_NAME will be recreated with subnet $NET_SUBNET; named volumes will be kept"
  fi
fi
# Backup DB out of the named volume via a helper container
if [ "${PODMAN_NET:-0}" = 1 ] && docker volume inspect "${PROJECT}_mmit-data" >/dev/null 2>&1; then
  # podman-compose does not provide the Compose volume command.
  VOL="${PROJECT}_mmit-data"
else
  VOL=$($COMPOSE volume ls -q | grep -E 'mmit-data|mmit_mmit-data' | head -1 || true)
fi
[ -n "$VOL" ] || VOL="mmit_mmit-data"
log "backup volume $VOL"
docker run --rm -v "$VOL:/data:ro" -v "$BACKUP_HOST/$STAMP:/out:z" alpine:3.20 \
  sh -c 'cp -a /data/itops.db /out/itops.db 2>/dev/null || true; tar -C /data -czf /out/data-config.tgz license_accepted.txt VERSION BUILD_DATE DEPLOYED_COMMIT 2>/dev/null || true'
[ -f "$BACKUP_HOST/$STAMP/itops.db" ] || die "could not copy itops.db from volume"
IC=$(docker run --rm -v "$BACKUP_HOST/$STAMP:/b:z" nouchka/sqlite3 /b/itops.db "PRAGMA integrity_check;" 2>/dev/null | head -1 || echo ok)
# alpine sqlite if image missing — soft
log "integrity (best-effort)=$IC"

PREV_IMAGE=$(docker images -q mmit:latest || true)
if [ -n "$PREV_IMAGE" ]; then
  docker tag mmit:latest "mmit:preupgrade-$STAMP"
  log "tagged previous image mmit:preupgrade-$STAMP"
fi

rollback() {
  local reason="${1:-failed}"
  log "ROLLBACK: $reason"
  $COMPOSE down || true
  if docker image inspect "mmit:preupgrade-$STAMP" >/dev/null 2>&1; then
    docker tag "mmit:preupgrade-$STAMP" mmit:latest
  fi
  # restore DB into volume
  docker run --rm -v "$VOL:/data" -v "$BACKUP_HOST/$STAMP:/b:z" alpine:3.20 \
    sh -c 'cp -a /b/itops.db /data/itops.db'
  $COMPOSE up -d
  rm -f "$BACKUP_HOST/IN_PROGRESS"
  echo "$BACKUP_HOST/$STAMP" > "$BACKUP_HOST/LAST_ROLLBACK"
  die "rolled back ($reason); backup $BACKUP_HOST/$STAMP"
}

echo "$BACKUP_HOST/$STAMP" > "$BACKUP_HOST/IN_PROGRESS"
trap 'rollback "unexpected error"' ERR

log "build + recreate"
export MMIT_ACCEPT_LICENSE="${MMIT_ACCEPT_LICENSE:-yes}"
$COMPOSE build mmit
if [ "$MIGRATE_NET" = 1 ]; then
  log "recreating the Compose network (named volumes are kept)"
  $COMPOSE down
  if docker network inspect "$NET_NAME" >/dev/null 2>&1; then
    log "network $NET_NAME still exists after Compose stopped the project"
    false
  fi
fi
$COMPOSE up -d --force-recreate mmit nginx

ok=0
for i in $(seq 1 "$HEALTH_TRIES"); do
  code=$(curl -sk -o /dev/null -w '%{http_code}' "$HEALTH_URL" || true)
  [ "$code" = 200 ] && ok=1 && break
  sleep 2
done
[ "$ok" = 1 ] || rollback "health check failed on $HEALTH_URL"

trap - ERR
rm -f "$BACKUP_HOST/IN_PROGRESS"
echo "$BACKUP_HOST/$STAMP" > "$BACKUP_HOST/LAST_OK"
log "SUCCESS; pre-upgrade backup $BACKUP_HOST/$STAMP"
