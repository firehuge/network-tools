#!/usr/bin/env bash
# Compatibility shim: the server (bare-metal / VM) installer lives in install/server/install.sh.
# Container install: see install/container/README.md.
# Hardened host profile: install/install.sh --hardened [options]  ->  install/hardened-install.sh (see docs/HARDENED-INSTALL.md)
for a in "$@"; do
  if [ "$a" = --hardened ]; then exec bash "$(cd "$(dirname "$0")" && pwd)/hardened-install.sh" "$@"; fi
done
exec bash "$(cd "$(dirname "$0")" && pwd)/server/install.sh" "$@"
