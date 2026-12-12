#!/usr/bin/env bash
# Compatibility shim: the server installer lives in install/server/install.sh (via install/install.sh).
exec bash "$(cd "$(dirname "$0")/.." && pwd)/install/install.sh" "$@"
