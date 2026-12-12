#!/usr/bin/env bash
# Require explicit acceptance of install/LEGAL_NOTICE.txt before proceeding.
# Non-interactive: MMIT_ACCEPT_LICENSE=yes (or ACCEPT / 1 / true).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NOTICE="${MMIT_LEGAL_NOTICE:-$HERE/LEGAL_NOTICE.txt}"
VERSION="2026-11-09-apache-2.0"
RECORD_DIR="${ACCEPT_RECORD_DIR:-${MMIT_DATA_DIR:-/opt/mmit/data}}"

if [ ! -f "$NOTICE" ]; then
  echo "ERROR: legal notice file missing: $NOTICE" >&2
  exit 1
fi

echo
echo "======== MMIT legal notice (Apache License 2.0) ========"
cat "$NOTICE"
echo "====================================================================="
echo

METHOD="prompt"
accept_val="${MMIT_ACCEPT_LICENSE:-}"
case "$(echo "$accept_val" | tr "[:upper:]" "[:lower:]")" in
  yes|y|1|true|accept) METHOD="env" ;;
  *)
    if [ ! -t 0 ]; then
      echo "Non-interactive install requires MMIT_ACCEPT_LICENSE=yes after you have read install/LEGAL_NOTICE.txt." >&2
      echo "Install cancelled (no changes made by this acceptance step)." >&2
      exit 2
    fi
    printf "Type ACCEPT to continue installing MMIT (or anything else to cancel): "
    read -r ans || true
    if [ "$(echo "${ans:-}" | tr "[:lower:]" "[:upper:]")" != "ACCEPT" ]; then
      echo "Install cancelled — legal notice not accepted." >&2
      exit 2
    fi
    METHOD="prompt"
    ;;
esac

mkdir -p "$RECORD_DIR"
{
  echo "accepted_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "notice_version=$VERSION"
  echo "accepted_by=${SUDO_USER:-${USER:-unknown}}"
  echo "method=$METHOD"
  echo "host=$(hostname 2>/dev/null || echo unknown)"
} > "$RECORD_DIR/license_accepted.txt"
chmod 644 "$RECORD_DIR/license_accepted.txt" 2>/dev/null || true
echo "Legal notice accepted (version $VERSION). Recorded at $RECORD_DIR/license_accepted.txt"
