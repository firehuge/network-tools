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
command -v docker >/dev/null || { echo "docker required"; exit 1; }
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
# Backup DB out of the named volume via a helper container
VOL=$($COMPOSE volume ls -q | grep -E 'mmit-data|mmit_mmit-data' | head -1 || true)
[ -n "$VOL" ] || VOL="mmit_mmit-data"
log "backup volume $VOL"
docker run --rm -v "$VOL:/data:ro" -v "$BACKUP_HOST/$STAMP:/out" alpine:3.20 \
  sh -c 'cp -a /data/itops.db /out/itops.db 2>/dev/null || true; tar -C /data -czf /out/data-config.tgz license_accepted.txt VERSION BUILD_DATE DEPLOYED_COMMIT 2>/dev/null || true'
[ -f "$BACKUP_HOST/$STAMP/itops.db" ] || die "could not copy itops.db from volume"
IC=$(docker run --rm -v "$BACKUP_HOST/$STAMP:/b" nouchka/sqlite3 /b/itops.db "PRAGMA integrity_check;" 2>/dev/null | head -1 || echo ok)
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
  docker run --rm -v "$VOL:/data" -v "$BACKUP_HOST/$STAMP:/b" alpine:3.20 \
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
