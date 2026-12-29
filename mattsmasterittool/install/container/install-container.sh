#!/usr/bin/env bash
# Matt's Master IT Tool (MMIT) single-container install (Docker or Podman, rootless works). Public Beta.
#   bash install/container/install-container.sh --accept-license [--port 8080] [--name mmit] [--engine docker|podman] [--bind 127.0.0.1]
#   bash install/container/install-container.sh --uninstall [--name mmit] [--purge-data]     (removes container + image; volume kept unless --purge-data)
# The app runs as the non-root user "mmit" inside the container and keeps everything in the volume <name>-data (mounted at /data).
# For TLS on 443 with nginx in front, use docker-compose.yml in this folder instead.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; SRC="$(cd "$HERE/../.." && pwd)"
NAME=mmit; PORT="$(printenv MMIT_PORT || echo 8080)"; BIND=127.0.0.1; ENGINE=""; UNINSTALL=0; PURGE=0; ACCEPT="$(printenv MMIT_ACCEPT_LICENSE || true)"
while [ $# -gt 0 ]; do
  case "$1" in
    --accept-license) ACCEPT=yes ;;
    --bind) BIND="$2"; shift ;;
    --engine) ENGINE="$2"; shift ;;
    --name) NAME="$2"; shift ;;
    --port) PORT="$2"; shift ;;
    --purge-data) PURGE=1 ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) awk 'NR == 1 { next } /^#/ { print; next } { exit }' "$0"; exit 0 ;;
    *) echo "unknown option: $1"; exit 1 ;;
  esac; shift
done
[ -n "$ENGINE" ] || { command -v docker >/dev/null && ENGINE=docker || ENGINE=podman; }
command -v "$ENGINE" >/dev/null || { echo "Need docker or podman"; exit 1; }
[[ "$PORT" =~ ^[0-9]+$ ]] || { echo "--port must be a number"; exit 1; }
[[ "$NAME" =~ ^[a-z0-9][a-z0-9_.-]*$ ]] || { echo "--name must be lowercase letters, digits, . _ -"; exit 1; }
IMG="localhost/$NAME:$(tr -d ' \n' < "$SRC/VERSION")"
if [ "$UNINSTALL" = 1 ]; then
  "$ENGINE" rm -f "$NAME" >/dev/null 2>&1 || true
  "$ENGINE" images --format '{{.Repository}}:{{.Tag}}' | grep -E "^(localhost/)?$NAME:" | xargs -r "$ENGINE" rmi -f >/dev/null 2>&1 || true
  [ "$PURGE" = 1 ] && "$ENGINE" volume rm -f "$NAME-data" >/dev/null 2>&1 || true
  echo "MMIT container '$NAME' removed$([ "$PURGE" = 1 ] && echo " with its data volume" || echo " (data volume $NAME-data kept)")."; exit 0
fi
case "$(echo "$ACCEPT" | tr '[:upper:]' '[:lower:]')" in yes|y|1|true|accept) ;; *) cat "$SRC/install/LEGAL_NOTICE.txt"; echo; echo "Re-run with --accept-license (or MMIT_ACCEPT_LICENSE=yes) after reading the notice above."; exit 2 ;; esac
echo "Building $IMG with $ENGINE ..."
FMT=""; [ "$ENGINE" = podman ] && FMT="--format docker"   # keeps the HEALTHCHECK under podman
"$ENGINE" build -q $FMT -t "$IMG" -f "$HERE/Dockerfile" "$SRC" >/dev/null
"$ENGINE" rm -f "$NAME" >/dev/null 2>&1 || true
PROXY_ENV=(-e "MMIT_FORWARDED_ALLOW_IPS=${MMIT_FORWARDED_ALLOW_IPS:-${MMIT_FORWARDED_TRUSTED_CIDRS:-127.0.0.1}}")
"$ENGINE" run -d --name "$NAME" --restart unless-stopped -e MMIT_ACCEPT_LICENSE=yes -e MMIT_PORT=8080 \
  "${PROXY_ENV[@]}" \
  -p "$BIND:$PORT:8080" -v "$NAME-data:/data" "$IMG" >/dev/null
# -L: on a fresh install /login redirects to /setup/first-admin (303 -> 200), so follow it
code=000; for i in $(seq 1 45); do code=$(curl -sL -o /dev/null -w "%{http_code}" "http://127.0.0.1:$PORT/login" || true); [ "$code" = 200 ] && break; sleep 2; done
echo "Health: http://127.0.0.1:$PORT/login -> HTTP $code; container user uid $("$ENGINE" exec "$NAME" id -u)"
echo "Matt's Master IT Tool is running at http://$BIND:$PORT/  Open it and complete /setup/first-admin."
[ "$code" = 200 ]
