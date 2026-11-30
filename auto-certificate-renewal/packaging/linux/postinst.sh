#!/bin/sh
# Runs the same idempotent installer as a source install. Python/openssl come from package
# dependencies, so the installer never calls apt/dnf while the package manager holds its lock.
set -e
case "$1" in abort-*|remove|purge) exit 0;; esac
SD=""; [ -d /run/systemd/system ] || SD="--no-systemd"   # containers / chroots
/usr/share/acr/src/deploy/linux/install.sh $SD
