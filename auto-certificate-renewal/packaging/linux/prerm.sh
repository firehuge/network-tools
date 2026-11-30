#!/bin/sh
# Stop and remove the code on real removal only (not on upgrade). Data in /var/lib/acr and
# settings in /etc/acr are kept; delete them by hand, or run install.sh --uninstall --purge first.
set -e
case "$1" in upgrade|1) exit 0;; esac   # deb: "upgrade"; rpm: $1=1 means upgrade
SD=""; [ -d /run/systemd/system ] || SD="--no-systemd"
/usr/share/acr/src/deploy/linux/install.sh --uninstall $SD || true
