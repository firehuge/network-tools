#!/usr/bin/env bash
# Compatibility shim: the server (bare-metal / VM) installer lives in install/server/install.sh.
# Container install: see install/container/README.md.
exec bash "$(cd "$(dirname "$0")" && pwd)/server/install.sh" "$@"
