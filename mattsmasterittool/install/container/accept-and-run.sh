#!/bin/sh
# Container entry: require MMIT_ACCEPT_LICENSE=yes (or prior /data/license_accepted.txt for same version).
set -eu
NOTICE_VERSION="2026-11-09-draft"
DATA="${MMIT_DATA_DIR:-/data}"
NOTICE="/app/install/LEGAL_NOTICE.txt"
[ -f "$NOTICE" ] || NOTICE="/install/LEGAL_NOTICE.txt"
[ -f "$NOTICE" ] || NOTICE="/LEGAL_NOTICE.txt"

record_ok() {
  [ -f "$DATA/license_accepted.txt" ] || return 1
  grep -q "notice_version=$NOTICE_VERSION" "$DATA/license_accepted.txt" 2>/dev/null
}

if ! record_ok; then
  echo "======== MMIT legal notice (DRAFT — pending attorney review) ========"
  if [ -f "$NOTICE" ]; then cat "$NOTICE"; else echo "(notice file not bundled in image — see install/LEGAL_NOTICE.txt in the repo)"; fi
  echo "====================================================================="
  case "$(echo "${MMIT_ACCEPT_LICENSE:-}" | tr '[:upper:]' '[:lower:]')" in
    yes|y|1|true|accept) ;;
    *)
      echo "Container start blocked: set MMIT_ACCEPT_LICENSE=yes after reading the notice." >&2
      echo "Example: MMIT_ACCEPT_LICENSE=yes docker compose up -d" >&2
      exit 2
      ;;
  esac
  mkdir -p "$DATA"
  {
    echo "accepted_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "notice_version=$NOTICE_VERSION"
    echo "accepted_by=container"
    echo "method=env"
  } > "$DATA/license_accepted.txt"
  echo "Legal notice accepted (version $NOTICE_VERSION)."
fi
exec "$@"
